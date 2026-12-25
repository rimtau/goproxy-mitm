// Lệnh proxy chạy HTTPS debugging proxy trên máy cá nhân.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rimtau/goproxy-mitm/internal/proxy"
	"github.com/rimtau/goproxy-mitm/internal/upstream"
)

// shutdownGrace là thời gian chờ các request đang chạy khi tắt chương trình.
const shutdownGrace = 5 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := run(ctx, os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// run chạy proxy cho tới khi ctx bị hủy.
func run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(out)
	listen := fs.String("listen", "127.0.0.1:8080", "loopback address to listen on")
	fs.String("config", "", "YAML config file") // KHUNG: chưa dùng
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	ln, err := proxy.Listen(*listen)
	if err != nil {
		return err
	}
	up := upstream.NewDirect(upstream.Options{Self: ln.Addr()})
	defer up.Close()
	srv := proxy.New(proxy.Config{
		Upstream: up,
		Logger:   slog.New(slog.NewTextHandler(out, nil)),
	})
	fmt.Fprintf(out, "proxy listening on %s\n", ln.Addr())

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
