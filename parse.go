package main

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Hop is one line of a traceroute capture. A hop may collect answers from
// several addresses (route changes mid-hop) and mixes replies with `*`
// timeouts and ICMP error markers (`!H`, `!N`, ...).
type Hop struct {
	Number    int
	Addresses []string
	RTTs      []float64
	Timeouts  int
	Markers   []string
}

// Trace is a parsed traceroute run.
type Trace struct {
	Dest string
	Hops []Hop
}

// ParseError points at the physical line that caused the problem. Line 0
// means the problem is with the input as a whole.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string {
	if e.Line <= 0 {
		return e.Msg
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
}

func perr(line int, format string, args ...any) error {
	return &ParseError{Line: line, Msg: fmt.Sprintf(format, args...)}
}

func isIP(s string) bool {
	return net.ParseIP(s) != nil
}

func isFloat(s string) bool {
	v, err := strconv.ParseFloat(s, 64)
	return err == nil && v == v // rejects NaN
}

// "traceroute to host (ip), 30 hops max" / "traceroute6 to 2001:db8::1 (2001:db8::1), ..."
var headerRE = regexp.MustCompile(`^traceroute6?\s+to\s+(\S+)(?:\s+\(([^)]+)\))?`)

func parseHeader(line string, lineNo int) (string, error) {
	m := headerRE.FindStringSubmatch(line)
	if m == nil {
		return "", perr(lineNo, "malformed traceroute header (expected 'traceroute to <host> (<ip>), ...')")
	}
	host := strings.TrimSuffix(m[1], ",")
	if m[2] != "" && isIP(m[2]) {
		return m[2], nil
	}
	if isIP(host) {
		return host, nil
	}
	return "", perr(lineNo, "cannot determine destination address from header (capture with traceroute -n)")
}

func parseHop(line string, lineNo, prev int) (Hop, error) {
	fields := strings.Fields(line)
	num, err := strconv.Atoi(fields[0])
	if err != nil || num <= 0 {
		return Hop{}, perr(lineNo, "hop number must be a positive integer, got %q", fields[0])
	}
	if prev > 0 && num <= prev {
		return Hop{}, perr(lineNo, "hop numbers must increase (got %d after %d)", num, prev)
	}

	hop := Hop{Number: num}
	addAddr := func(a string) {
		for _, seen := range hop.Addresses {
			if seen == a {
				return
			}
		}
		hop.Addresses = append(hop.Addresses, a)
	}

	for i := 1; i < len(fields); i++ {
		t := fields[i]
		switch {
		case t == "*":
			hop.Timeouts++
		case strings.HasPrefix(t, "!"):
			hop.Markers = append(hop.Markers, t)
		case strings.HasPrefix(t, "MPLS:"):
			// MPLS label stacks (traceroute -e) carry no routing information we use.
		case i+1 < len(fields) && fields[i+1] == "ms" && isFloat(t):
			rtt, _ := strconv.ParseFloat(t, 64)
			hop.RTTs = append(hop.RTTs, rtt)
			i++
		default:
			// Addresses may be bare (`198.51.100.9`), parenthesised
			// (`gw.example.net (198.51.100.9)`) or comma-terminated.
			if cand := strings.Trim(t, "(),"); isIP(cand) {
				addAddr(cand)
			}
			// Anything else is a host name; the address next to it is what matters.
		}
	}
	if len(hop.RTTs) == 0 && hop.Timeouts == 0 && len(hop.Markers) == 0 {
		return Hop{}, perr(lineNo, "hop %d has no probe results", num)
	}
	return hop, nil
}

// Parse reads the output of `traceroute -n` or `traceroute6 -n`.
//
// Supported: one `traceroute to ...` header, then numbered hop lines with
// address tokens, RTTs written as `<number> ms`, `*` timeouts, ICMP markers
// (`!H`, `!N`, ...) and optional `MPLS:` annotations. Continuation lines and
// mtr reports are rejected with a message pointing at the line.
func Parse(text string) (*Trace, error) {
	tr := &Trace{}
	haveHeader := false
	prev := 0
	for n, raw := range strings.Split(text, "\n") {
		lineNo := n + 1
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "traceroute") {
			if haveHeader {
				return nil, perr(lineNo, "unexpected second traceroute header")
			}
			dest, err := parseHeader(line, lineNo)
			if err != nil {
				return nil, err
			}
			tr.Dest = dest
			haveHeader = true
			continue
		}
		if !haveHeader {
			return nil, perr(lineNo, "expected a 'traceroute to ...' header before the hops")
		}
		if line[0] < '0' || line[0] > '9' {
			return nil, perr(lineNo, "expected a hop number at the start of the line (continuation lines are not supported)")
		}
		hop, err := parseHop(line, lineNo, prev)
		if err != nil {
			return nil, err
		}
		prev = hop.Number
		tr.Hops = append(tr.Hops, hop)
	}
	if !haveHeader {
		return nil, fmt.Errorf("no traceroute header found (expected 'traceroute to <host> (<ip>), ...')")
	}
	if len(tr.Hops) == 0 {
		return nil, fmt.Errorf("trace has no hops")
	}
	return tr, nil
}
