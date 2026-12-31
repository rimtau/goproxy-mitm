// Lệnh proxy chạy HTTPS debugging proxy trên máy cá nhân.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/capture"
	"github.com/rimtau/goproxy-mitm/internal/config"
	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

const defaultListen = "127.0.0.1:8080"

// shutdownGrace là thời gian chờ các request đang chạy khi tắt chương trình.
const shutdownGrace = 5 * time.Second

func main() {
	// Thư viện chuẩn có thể tự ghi dữ liệu server gửi ra log mặc định, tức là stderr.
	log.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	args := os.Args[1:]
	switch {
	case len(args) > 0 && args[0] == "ca":
		err = caCommand(args[1:], os.Stdout, os.Stderr)
	case len(args) > 0 && args[0] == "flows":
		stop() // chỉ đọc file, để Ctrl+C dừng ngay
		err = flowsCommand(args[1:], os.Stdout, os.Stderr)
	default:
		err = run(ctx, args, os.Stderr)
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// isSet cho biết cờ name có được ghi trên dòng lệnh không.
func isSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// decryption chuẩn bị việc giải mã HTTPS theo cfg. Trả về nil nếu giải mã bị tắt; khi
// đó CA không được tạo hay đọc.
func decryption(cfg *config.Config) (d *proxy.Decrypt, notes []string, err error) {
	d = &proxy.Decrypt{}
	if d.Passthrough, err = upstream.ParseHostList(cfg.Passthrough); err != nil {
		return nil, nil, fmt.Errorf("config: tls.passthrough%w", err)
	}
	if d.Insecure, err = upstream.ParseHostList(cfg.InsecureHosts); err != nil {
		return nil, nil, fmt.Errorf("config: tls.insecure_hosts%w", err)
	}
	if d.HTTP1Only, err = upstream.ParseHostList(cfg.HTTP1Only); err != nil {
		return nil, nil, fmt.Errorf("config: tls.http1_only%w", err)
	}
	if d.Passthrough.All() {
		return nil, []string{`HTTPS decryption: off (tls.passthrough contains "*")`}, nil
	}
	if d.CA, notes, err = openCA(); err != nil {
		return nil, nil, err
	}
	status := "HTTPS decryption: on, " + countHosts(d.Passthrough, "passthrough")
	if d.HTTP1Only.Len() > 0 {
		status += ", " + countHosts(d.HTTP1Only, "http1_only")
	}
	return d, append([]string{status}, notes...), nil
}

func countHosts(l upstream.HostList, name string) string {
	hosts := "hosts"
	if l.Len() == 1 {
		hosts = "host"
	}
	return fmt.Sprintf("%d %s %s", l.Len(), name, hosts)
}

// openCapture mở file flow và gắn nó vào srv.
func openCapture(cfg *config.Config, logger *slog.Logger, srv *proxy.Config) (f *capture.File, warnings []string, err error) {
	c := cfg.Capture
	if srv.OnlyRecord, err = upstream.ParseHostList(c.Hosts); err != nil {
		return nil, nil, fmt.Errorf("config: capture.hosts%w", err)
	}
	f, warnings, err = capture.Open(capture.Config{
		Path: c.File, MaxBody: c.MaxBody, MaxFile: c.MaxFile, MaxFiles: c.MaxFiles,
		RedactHeaders: c.RedactHeaders, RedactQuery: c.RedactQuery, Logger: logger,
	})
	if err != nil {
		return nil, nil, err
	}
	srv.Recorder = f
	if srv.NeverRecord.All() {
		warnings = append(warnings, `capture.file stays empty because tls.passthrough contains "*"`)
	}
	return f, warnings, nil
}

// run chạy proxy cho tới khi ctx bị hủy.
func run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprintf(out, "usage: proxy [flags]\n%s\n%s\n\nflags:\n",
			strings.Replace(caUsage, "usage:", "      ", 1), strings.Replace(flowsUsage, "usage:", "      ", 1))
		fs.PrintDefaults()
	}
	listen := fs.String("listen", defaultListen, "loopback address to listen on; overrides the config file")
	configPath := fs.String("config", "", "YAML config file; without it every connection is direct")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	cfg := &config.Config{Default: upstream.DirectName}
	if *configPath != "" {
		var err error
		if cfg, err = config.Load(*configPath, os.LookupEnv); err != nil {
			return err
		}
		if cfg.Listen != "" {
			// Kiểm tra cả khi -listen ghi đè, để lỗi trong file không bị che đi.
			if err := proxy.CheckListenAddr(cfg.Listen); err != nil {
				return fmt.Errorf("config: listen: %w", err)
			}
			if !isSet(fs, "listen") {
				*listen = cfg.Listen
			}
		}
	}

	decrypt, notes, err := decryption(cfg)
	if err != nil {
		return err
	}
	ln, err := proxy.Listen(*listen)
	if err != nil {
		return err
	}
	up, err := upstream.NewRouter(upstream.RouterConfig{
		Options: upstream.Options{Self: ln.Addr()},
		Proxies: cfg.Upstreams,
		Rules:   cfg.Rules,
		Default: cfg.Default,
	})
	if err != nil {
		ln.Close()
		return fmt.Errorf("config: %w", err)
	}
	defer up.Close()
	logger := slog.New(slog.NewTextHandler(out, nil))
	never, err := upstream.ParseHostList(cfg.Passthrough)
	if err != nil {
		ln.Close()
		return fmt.Errorf("config: tls.passthrough%w", err)
	}
	srvCfg := proxy.Config{Upstream: up, Logger: logger, Decrypt: decrypt, NeverRecord: never}
	if cfg.Capture != nil {
		flows, more, err := openCapture(cfg, logger, &srvCfg)
		if err != nil {
			ln.Close()
			return err
		}
		defer flows.Close()
		cfg.Warnings = append(cfg.Warnings, more...)
		notes = append(notes, "recording flows to "+cfg.Capture.File,
			"  known secret headers and query parameters are redacted; bodies are NOT redacted")
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintln(out, "warning:", w)
	}
	srv := proxy.New(srvCfg)
	fmt.Fprintf(out, "proxy listening on %s\n", ln.Addr())
	for _, note := range notes {
		fmt.Fprintln(out, note)
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	select {
	case err := <-serveErr:
		return fmt.Errorf("client: %w", err)
	case <-ctx.Done():
	}

	graceCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(graceCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return <-serveErr
}
