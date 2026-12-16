// Command netpath analyses `traceroute -n` captures: routing loops, silent
// hop runs, private addresses leaking after public hops, latency jumps and
// (when a reverse trace is supplied) forward/reverse asymmetry.
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const version = "1.0.0"

//go:embed fixtures/forward.txt
var demoForward string

//go:embed fixtures/reverse.txt
var demoReverse string

const (
	demoForwardLabel = "fixtures/forward.txt"
	demoReverseLabel = "fixtures/reverse.txt"
)

const usageText = `netpath ` + version + ` — traceroute path analyser

usage:
  netpath check FILE [--reverse FILE] [--json] [--color|--no-color]
  netpath demo       [--json] [--color|--no-color]
  netpath version
  netpath help

reads a traceroute -n (or traceroute6 -n) capture and reports:
  NP001  CRIT  destination was never reached (missing from hops or an ICMP error marker)
  NP002  CRIT  routing loop — the same address appears on more than one hop
  NP003  WARN  three or more silent hops in a row
  NP004  WARN  private or CGNAT address after a public hop
  NP005  WARN  latency jumps by more than 100 ms over the previous responding hop
  NP006  WARN  forward and reverse traces share no intermediate hops (needs --reverse)

Exit codes: 0 no findings · 1 warnings only · 2 critical finding or unreadable input
`

type options struct {
	json    bool
	color   bool
	noColor bool
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func colorEnabled(o options, stdout io.Writer) bool {
	if o.noColor {
		return false
	}
	if o.color {
		return true
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" {
		return true
	}
	return isTerminal(stdout)
}

func readFileError(err error) string {
	msg := err.Error()
	var pe *os.PathError
	if errors.As(err, &pe) {
		msg = pe.Err.Error()
	}
	return msg
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintf(stdout, "netpath %s\n", version)
		return 0
	}
	cmd := args[0]
	if cmd != "check" && cmd != "demo" {
		fmt.Fprintf(stderr, "netpath: unknown command %q (try: netpath help)\n", cmd)
		return 2
	}

	var opts options
	file, reverse := "", ""
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			opts.json = true
		case a == "--color":
			opts.color = true
		case a == "--no-color":
			opts.noColor = true
		case a == "--reverse":
			if cmd != "check" {
				fmt.Fprintln(stderr, "netpath: --reverse is only valid with check")
				return 2
			}
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "netpath: flag --reverse needs a value")
				return 2
			}
			i++
			reverse = args[i]
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "netpath: unknown flag %s\n", a)
			return 2
		case cmd == "demo":
			fmt.Fprintf(stderr, "netpath: demo takes no positional arguments (got %q)\n", a)
			return 2
		case file == "":
			file = a
		default:
			fmt.Fprintf(stderr, "netpath: expected one trace file, got %q as well\n", a)
			return 2
		}
	}

	var fwdText, fwdLabel, revText, revLabel string
	if cmd == "demo" {
		fwdText, fwdLabel = demoForward, demoForwardLabel
		revText, revLabel = demoReverse, demoReverseLabel
	} else {
		if file == "" {
			fmt.Fprintln(stderr, "netpath: check needs a trace file (try: netpath check trace.txt)")
			return 2
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintf(stderr, "netpath: cannot read %s: %s\n", file, readFileError(err))
			return 2
		}
		fwdText, fwdLabel = string(raw), file
		if reverse != "" {
			raw, err := os.ReadFile(reverse)
			if err != nil {
				fmt.Fprintf(stderr, "netpath: cannot read %s: %s\n", reverse, readFileError(err))
				return 2
			}
			revText, revLabel = string(raw), reverse
		}
	}

	tr, err := Parse(fwdText)
	if err != nil {
		fmt.Fprintf(stderr, "netpath: %s: %v\n", fwdLabel, err)
		return 2
	}
	var rev *Trace
	hasReverse := revLabel != ""
	if hasReverse {
		rev, err = Parse(revText)
		if err != nil {
			fmt.Fprintf(stderr, "netpath: %s: %v\n", revLabel, err)
			return 2
		}
	}

	rep := Analyze(tr, rev, fwdLabel, revLabel, hasReverse)
	if opts.json {
		fmt.Fprint(stdout, AsJSON(rep))
	} else {
		fmt.Fprint(stdout, Render(rep, colorEnabled(opts, stdout)))
	}
	return rep.ExitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
