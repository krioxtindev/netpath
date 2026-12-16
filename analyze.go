package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Finding is one problem reported by the analyser.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Ref      string `json:"ref"`
	Title    string `json:"title"`
}

// Report is the result of analysing a forward trace, optionally compared
// against a reverse trace.
type Report struct {
	TraceFile   string
	ReverseFile string
	HasReverse  bool
	Dest        string
	Hops        int
	ReverseHops int
	SharedHops  int
	Reached     bool
	Findings    []Finding
	Critical    int
	Warnings    int
	ExitCode    int
}

const (
	sevCrit      = "CRIT"
	sevWarn      = "WARN"
	jumpMs       = 100.0 // a responding hop slower than the previous one by more than this is a jump
	minSilentRun = 3     // consecutive all-timeout hops needed for NP003
)

func ref(line int) string { return fmt.Sprintf("hop %d", line) }

// addrKind classifies an address as private, cgnat, loopback or public.
func addrKind(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil {
		return "public"
	}
	if v4 := ip.To4(); v4 != nil {
		a, b := v4[0], v4[1]
		switch {
		case a == 127:
			return "loopback"
		case a == 10:
			return "private"
		case a == 172 && b >= 16 && b <= 31:
			return "private"
		case a == 192 && b == 168:
			return "private"
		case a == 169 && b == 254:
			return "private"
		case a == 100 && b >= 64 && b <= 127:
			return "cgnat"
		}
		return "public"
	}
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return "private"
	}
	return "public"
}

// joinHops renders "2 and 7", "2, 5 and 7".
func joinHops(hops []int) string {
	parts := make([]string, len(hops))
	for i, n := range hops {
		parts[i] = strconv.Itoa(n)
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func minFloat(vals []float64) float64 {
	m := vals[0]
	for _, v := range vals[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

// Analyze applies NP001–NP006. `reverse` may be nil; when present it is only
// used for the symmetry check (NP006).
func Analyze(tr *Trace, reverse *Trace, file, revFile string, hasReverse bool) *Report {
	rep := &Report{TraceFile: file, ReverseFile: revFile, HasReverse: hasReverse, Dest: tr.Dest, Hops: len(tr.Hops)}

	var findings []Finding
	add := func(id, sev, r, title string) {
		findings = append(findings, Finding{ID: id, Severity: sev, Ref: r, Title: title})
	}

	// --- NP002 routing loops -------------------------------------------------
	seenAt := map[string][]int{}
	var order []string
	for _, h := range tr.Hops {
		for _, a := range h.Addresses {
			if _, ok := seenAt[a]; !ok {
				order = append(order, a)
			}
			seenAt[a] = append(seenAt[a], h.Number)
		}
	}
	for _, a := range order {
		hops := seenAt[a]
		if len(hops) < 2 {
			continue
		}
		add("NP002", sevCrit, ref(hops[len(hops)-1]),
			fmt.Sprintf("routing loop: %s appears at hops %s", a, joinHops(hops)))
	}

	// --- NP003 silent runs ---------------------------------------------------
	for i := 0; i < len(tr.Hops); {
		silent := func(h Hop) bool { return len(h.RTTs) == 0 && len(h.Markers) == 0 }
		if !silent(tr.Hops[i]) {
			i++
			continue
		}
		j := i
		for j < len(tr.Hops) && silent(tr.Hops[j]) {
			j++
		}
		if run := j - i; run >= minSilentRun {
			add("NP003", sevWarn, ref(tr.Hops[i].Number),
				fmt.Sprintf("%d silent hops in a row (hops %d–%d) — probes got no reply", run, tr.Hops[i].Number, tr.Hops[j-1].Number))
		}
		i = j
	}

	// --- NP001 destination reached? -----------------------------------------
	reached := false
	for _, h := range tr.Hops {
		for _, a := range h.Addresses {
			if a == tr.Dest {
				reached = true
			}
		}
	}
	rep.Reached = reached

	markerAt := -1
	for i, h := range tr.Hops {
		if len(h.Markers) > 0 {
			markerAt = i
			break
		}
	}
	if markerAt >= 0 {
		h := tr.Hops[markerAt]
		who := "a hop"
		if len(h.Addresses) > 0 {
			who = h.Addresses[0]
		}
		add("NP001", sevCrit, ref(h.Number),
			fmt.Sprintf("destination %s not reached: %s returned %s at hop %d", tr.Dest, who, h.Markers[0], h.Number))
	} else if !reached {
		last := -1
		for i, h := range tr.Hops {
			if len(h.RTTs) > 0 {
				last = i
			}
		}
		if last >= 0 {
			h := tr.Hops[last]
			who := "an unnamed hop"
			if len(h.Addresses) > 0 {
				who = h.Addresses[0]
			}
			add("NP001", sevCrit, ref(h.Number),
				fmt.Sprintf("destination %s never reached — last responding hop is %s (hop %d)", tr.Dest, who, h.Number))
		} else {
			add("NP001", sevCrit, "path", fmt.Sprintf("destination %s never reached — no hop answered", tr.Dest))
		}
	}

	// --- NP004 private address after a public hop ----------------------------
	seenPublic := false
	for _, h := range tr.Hops {
		leak := ""
		for _, a := range h.Addresses {
			if k := addrKind(a); k == "private" || k == "cgnat" {
				leak = a
				break
			}
		}
		if leak != "" && seenPublic {
			label := "private"
			if addrKind(leak) == "cgnat" {
				label = "CGNAT"
			}
			add("NP004", sevWarn, ref(h.Number),
				fmt.Sprintf("%s address %s at hop %d after a public hop — internal routing leaked into the path", label, leak, h.Number))
		}
		for _, a := range h.Addresses {
			if addrKind(a) == "public" {
				seenPublic = true
			}
		}
	}

	// --- NP005 latency jumps -------------------------------------------------
	hasPrev, prev := false, 0.0
	for _, h := range tr.Hops {
		if len(h.RTTs) == 0 {
			continue
		}
		best := minFloat(h.RTTs)
		if hasPrev && best-prev > jumpMs {
			add("NP005", sevWarn, ref(h.Number),
				fmt.Sprintf("latency jumps +%.1f ms at hop %d (%.1f ms → %.1f ms)", best-prev, h.Number, prev, best))
		}
		prev, hasPrev = best, true
	}

	// --- NP006 asymmetric forward/reverse ------------------------------------
	if hasReverse && reverse != nil {
		fwd := map[string]bool{}
		for _, h := range tr.Hops {
			for _, a := range h.Addresses {
				if a != tr.Dest {
					fwd[a] = true
				}
			}
		}
		rev := map[string]bool{}
		for _, h := range reverse.Hops {
			for _, a := range h.Addresses {
				if a != reverse.Dest {
					rev[a] = true
				}
			}
		}
		shared := 0
		for a := range fwd {
			if rev[a] {
				shared++
			}
		}
		rep.ReverseHops = len(reverse.Hops)
		rep.SharedHops = shared
		if len(fwd) > 0 && len(rev) > 0 && shared == 0 {
			add("NP006", sevWarn, "path", "asymmetric route: forward and reverse share no intermediate hops")
		}
	}

	// Critical first, then by hop number, with path-level findings last.
	refOrder := func(r string) int {
		if n, err := strconv.Atoi(strings.TrimPrefix(r, "hop ")); err == nil && strings.HasPrefix(r, "hop ") {
			return n
		}
		return 1 << 30
	}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity != b.Severity {
			return a.Severity == sevCrit
		}
		if ra, rb := refOrder(a.Ref), refOrder(b.Ref); ra != rb {
			return ra < rb
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Title < b.Title
	})
	for _, f := range findings {
		if f.Severity == sevCrit {
			rep.Critical++
		} else {
			rep.Warnings++
		}
	}
	rep.Findings = findings
	switch {
	case rep.Critical > 0:
		rep.ExitCode = 2
	case rep.Warnings > 0:
		rep.ExitCode = 1
	}
	return rep
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
