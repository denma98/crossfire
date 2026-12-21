// Command crossfire replays recorded API traffic from one user as other
// users and unauthenticated, and reports broken object- and function-level
// authorization (OWASP API Top 10 API1 and API5).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/denma98/crossfire/internal/config"
	"github.com/denma98/crossfire/internal/engine"
	"github.com/denma98/crossfire/internal/har"
	"github.com/denma98/crossfire/internal/report"
)

const version = "0.1.0"

const usage = `crossfire: find broken object- and function-level authorization (BOLA/IDOR, BFLA)
by replaying recorded API traffic as other users and unauthenticated.

Usage:
  crossfire scan   --config crossfire.json [--allow host]... [--unsafe] [--rps 5]
                   [--baseline f] [--write-baseline f] [--fail-on high|medium|low|none]
                   [--json] [-o out] [-v]
  crossfire record --target http://localhost:5000 --out alice.har [--listen 127.0.0.1:8081]
  crossfire version

Only send traffic to systems you are authorized to test. crossfire refuses to
send requests to hosts that are not on the allow list, and replays only GET,
HEAD and OPTIONS unless --unsafe is given.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var code int
	var err error
	switch os.Args[1] {
	case "scan":
		code, err = cmdScan(os.Args[2:])
	case "record":
		err = cmdRecord(os.Args[2:])
	case "version":
		fmt.Println("crossfire", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		code = 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if code == 0 {
			code = 2
		}
	}
	os.Exit(code)
}

func cmdScan(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	cfgPath := fs.String("config", "crossfire.json", "identities and scope")
	var allow multi
	fs.Var(&allow, "allow", "host or host:port crossfire may send requests to (adds to the config's allow list)")
	unsafe := fs.Bool("unsafe", false, "also replay POST/PUT/PATCH/DELETE (can change or delete data: use a disposable environment)")
	rps := fs.Float64("rps", 5, "maximum requests per second")
	timeout := fs.Duration("timeout", 15*time.Second, "per-request timeout")
	threshold := fs.Float64("threshold", 0.8, "similarity at which a replayed response counts as the owner's data")
	baseline := fs.String("baseline", "", "known findings; only findings not in it count towards --fail-on")
	writeBaseline := fs.String("write-baseline", "", "write all current findings to this baseline file")
	failOn := fs.String("fail-on", "medium", "exit 1 when a new finding is at or above this severity (high, medium, low, none)")
	asJSON := fs.Bool("json", false, "JSON output")
	out := fs.String("o", "", "write the report to this file")
	verbose := fs.Bool("v", false, "show progress and full evidence")
	fs.Parse(args)

	if report.Rank(*failOn) == 0 {
		return 2, fmt.Errorf("--fail-on must be high, medium, low or none")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return 2, err
	}
	cfg.Allow = append(cfg.Allow, allow...)
	if *unsafe {
		fmt.Fprintln(os.Stderr, "warning: --unsafe replays state-changing requests as every identity; data may be changed or deleted")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	o := engine.Options{Unsafe: *unsafe, RPS: *rps, Timeout: *timeout, Threshold: *threshold}
	if *verbose {
		o.Log = os.Stderr
	}
	res, err := engine.Run(ctx, cfg, o)
	if err != nil && res == nil {
		return 2, err
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "interrupted: reporting what was tested so far")
	}

	var b *report.Baseline
	if *baseline != "" {
		if b, err = report.LoadBaseline(*baseline); err != nil {
			return 2, err
		}
	}
	fresh := report.New(res, b)

	var w io.Writer = os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return 2, err
		}
		defer f.Close()
		w = f
	}
	if *asJSON {
		report.JSON(w, res, fresh)
	} else {
		report.Text(w, res, fresh, *verbose)
	}
	if *writeBaseline != "" {
		if err := report.WriteBaseline(*writeBaseline, res); err != nil {
			return 2, err
		}
		fmt.Fprintf(os.Stderr, "baseline: %d findings written to %s\n", len(res.Findings), *writeBaseline)
	}
	if *failOn != "none" && report.AtLeast(fresh, *failOn) > 0 {
		fmt.Fprintf(os.Stderr, "crossfire: %d new finding(s) at or above %s\n", report.AtLeast(fresh, *failOn), *failOn)
		return 1, nil
	}
	return 0, nil
}

// cmdRecord runs a reverse proxy that writes everything passing through it
// to a HAR file, so scripted or manual sessions can be recorded per user.
func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	target := fs.String("target", "", "upstream API base URL (required)")
	listen := fs.String("listen", "127.0.0.1:8081", "address to listen on")
	outPath := fs.String("out", "", "HAR file to write (required)")
	fs.Parse(args)
	if *target == "" || *outPath == "" {
		return errors.New("--target and --out are required")
	}
	up, err := url.Parse(*target)
	if err != nil || up.Host == "" {
		return fmt.Errorf("--target %q is not an absolute URL", *target)
	}
	rec := &har.Recorder{}
	rec.OnEntry = func(f *har.File) {
		// Record the upstream URL, which is what scan replays.
		if err := f.Save(*outPath); err != nil {
			log.Printf("save: %v", err)
		}
	}
	proxy := httputil.NewSingleHostReverseProxy(up)
	proxy.Transport = rec
	base := proxy.Director
	proxy.Director = func(r *http.Request) {
		base(r)
		r.Host = up.Host
		r.Header.Del("Accept-Encoding") // keep bodies readable in the HAR
	}
	fmt.Fprintf(os.Stderr, "recording %s → %s into %s (Ctrl+C to stop)\n", *listen, up, *outPath)
	return http.ListenAndServe(*listen, proxy)
}
