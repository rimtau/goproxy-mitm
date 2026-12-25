package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/rimtau/goproxy-mitm/internal/flowview"
	"github.com/rimtau/goproxy-mitm/internal/private"
)

const flowsUsage = `usage: proxy flows list [-file FILE] [-host PATTERN] [-n COUNT]
       proxy flows show [-file FILE] [-body request|response [-out FILE]] ID`

// flowsCommand chạy lệnh "proxy flows ...".
func flowsCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(flowsUsage)
	}
	fs := flag.NewFlagSet("proxy flows "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "flows.jsonl", "flow file written by the proxy (capture.file)")
	switch args[0] {
	case "list":
		host := fs.String("host", "", "only list hosts matching this pattern, such as *.example.com")
		n := fs.Int("n", 50, "list at most this many flows, newest last")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return errors.New(flowsUsage)
		}
		if *n < 1 {
			return errors.New("-n must be at least 1")
		}
		return flowview.List(stdout, stderr, *file, *host, *n)
	case "show":
		body := fs.String("body", "", "write only this decompressed body: request or response")
		out := fs.String("out", "", "with -body, write to this new file instead of stdout")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New(flowsUsage)
		}
		switch *body {
		case "":
			if *out != "" {
				return errors.New("-out needs -body request or -body response")
			}
			return flowview.Show(stdout, stderr, *file, fs.Arg(0))
		case "request", "response":
			return exportBody(stdout, stderr, *file, fs.Arg(0), *body, *out)
		}
		return errors.New("-body must be request or response")
	}
	return errors.New(flowsUsage)
}

func exportBody(stdout, stderr io.Writer, file, id, which, out string) error {
	if out == "" {
		// Body nguyên vẹn có thể chứa lệnh điều khiển terminal.
		if f, ok := stdout.(*os.File); ok {
			if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
				return errors.New("a raw body is not written to the terminal; add -out FILE")
			}
		}
		return flowview.Body(stdout, stderr, file, id, which)
	}
	f, err := private.Create(out)
	if err != nil {
		return fmt.Errorf("-out: %w", err)
	}
	if err := errors.Join(flowview.Body(f, stderr, file, id, which), f.Close()); err != nil {
		os.Remove(out) // file do chính lệnh này vừa tạo
		return err
	}
	return nil
}
