package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	reportWidth = 100 // plus the leading space = 101 columns
	rightEdge   = 97
	refWidth    = 10
)

var (
	ansiReset    = "\x1b[0m"
	sevCode      = map[string]string{sevCrit: "31;1", sevWarn: "33;1"}
	resultCode   = map[int]string{0: "32;1", 1: "33;1", 2: "31;1"}
	exitCodeANSI = map[int]string{0: "32", 1: "33;1", 2: "31;1"}
)

func paint(on bool, code, text string) string {
	if !on {
		return text
	}
	return "\x1b[" + code + "m" + text + ansiReset
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func padRight(s string, n int) string {
	r := []rune(s)
	if len(r) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(r))
}

// wrapHanging breaks text on spaces so the first line fits firstBudget and the
// rest fit contBudget, prefixing continuation lines with indent spaces.
func wrapHanging(text string, firstBudget, contBudget, indent int) []string {
	var lines []string
	current := ""
	budget := func() int {
		if len(lines) == 0 {
			return max(8, firstBudget)
		}
		return max(8, contBudget)
	}
	for _, word := range strings.Fields(text) {
		for len([]rune(word)) > budget() {
			if current != "" {
				lines = append(lines, current)
				current = ""
			}
			b := budget()
			r := []rune(word)
			lines = append(lines, string(r[:b]))
			word = string(r[b:])
		}
		if current == "" {
			current = word
		} else if len([]rune(current))+1+len([]rune(word)) <= budget() {
			current += " " + word
		} else {
			lines = append(lines, current)
			current = word
		}
	}
	if current != "" {
		lines = append(lines, current)
	}
	if len(lines) == 0 {
		return []string{""}
	}
	out := []string{lines[0]}
	for _, ln := range lines[1:] {
		out = append(out, strings.Repeat(" ", indent)+ln)
	}
	return out
}

func section(on bool, title, meta string) string {
	left := "   " + title
	pad := rightEdge - len([]rune(left)) - len([]rune(meta))
	if pad < 1 {
		pad = 1
	}
	return paint(on, "1", left) + strings.Repeat(" ", pad) + paint(on, "2", meta)
}

// fileLine renders ` label     file · tail` inside the report width,
// shortening long paths from the left so the base name stays visible.
func fileLine(color bool, label, file, tail string) string {
	prefix := " " + padRight(label, 12)
	suffix := " · " + tail
	budget := rightEdge - len([]rune(prefix)) - len([]rune(suffix))
	r := []rune(file)
	if len(r) > budget && budget > 1 {
		file = "…" + string(r[len(r)-(budget-1):])
	}
	return prefix + paint(color, "1", file) + suffix
}

func verdict(rep *Report) string {
	switch rep.ExitCode {
	case 2:
		return fmt.Sprintf("%d critical · %s — fix the routing loop before the next change window", rep.Critical, plural(rep.Warnings, "warning"))
	case 1:
		return fmt.Sprintf("%s · 0 critical — review the path when convenient", plural(rep.Warnings, "warning"))
	default:
		return "path is clean — every hop answered, no loops, no leaks, no latency spikes"
	}
}

// Render produces the terminal report. Pass color=true/false to force colours.
func Render(rep *Report, color bool) string {
	var b strings.Builder
	rule := paint(color, "90", " "+strings.Repeat("─", reportWidth))

	titleLeft := " netpath " + version + "  "
	subtitle := "traceroute path analyser"
	right := "path analysis"
	pad := reportWidth + 1 - len([]rune(titleLeft+subtitle)) - len([]rune(right))
	if pad < 1 {
		pad = 1
	}
	fmt.Fprintf(&b, "%s%s%s%s\n", paint(color, "1;36", titleLeft), paint(color, "2", subtitle), strings.Repeat(" ", pad), paint(color, "90", right))
	b.WriteString(rule + "\n")

	state := "reached"
	if !rep.Reached {
		state = "not reached"
	}
	b.WriteString(fileLine(color, "trace", rep.TraceFile, fmt.Sprintf("%s · %s · %s", rep.Dest, plural(rep.Hops, "hop"), state)) + "\n")
	if rep.HasReverse {
		b.WriteString(fileLine(color, "reverse", rep.ReverseFile, fmt.Sprintf("%s · %d shared with forward", plural(rep.ReverseHops, "hop"), rep.SharedHops)) + "\n")
	}
	fmt.Fprintf(&b, " %s  %s\n", paint(color, "2", "rules     "), "loops · silent runs ≥3 hops · private leaks · latency jumps >100 ms · asymmetry")
	critTxt := fmt.Sprintf("%d critical", rep.Critical)
	warnTxt := plural(rep.Warnings, "warning")
	fmt.Fprintf(&b, " %s  %s · %s\n", paint(color, "2", "result    "), paint(color, sevCode[sevCrit], critTxt), paint(color, sevCode[sevWarn], warnTxt))
	b.WriteString(rule + "\n")

	meta := fmt.Sprintf("%d critical · %s", rep.Critical, plural(rep.Warnings, "warning"))
	b.WriteString(section(color, "FINDINGS", meta) + "\n")
	if len(rep.Findings) == 0 {
		b.WriteString(" " + paint(color, "32", "No findings: every hop answered, no loops, no private leaks after public hops, no latency jumps.") + "\n")
	}
	prefixLen := 3 + 5 + 1 + 5 + 2 + refWidth + 1
	content := rightEdge - prefixLen
	for _, f := range rep.Findings {
		head := fmt.Sprintf("   %s %s %s ", paint(color, sevCode[f.Severity], padRight(f.Severity, 5)), padRight(f.ID, 5), paint(color, "2", padRight(truncate(f.Ref, refWidth), refWidth)))
		chunks := wrapHanging(f.Title, content, content, prefixLen)
		b.WriteString(head + chunks[0] + "\n")
		for _, c := range chunks[1:] {
			b.WriteString(c + "\n")
		}
	}
	b.WriteString(rule + "\n")
	fmt.Fprintf(&b, " %s  %s · %s\n", paint(color, "2", "verdict   "), paint(color, resultCode[rep.ExitCode], verdict(rep)), paint(color, exitCodeANSI[rep.ExitCode], fmt.Sprintf("exit %d", rep.ExitCode)))
	return b.String()
}

type jsonSummary struct {
	Critical int `json:"critical"`
	Warnings int `json:"warnings"`
}

type jsonReport struct {
	Tool        string      `json:"tool"`
	Version     string      `json:"version"`
	Trace       string      `json:"trace"`
	Destination string      `json:"destination"`
	Hops        int         `json:"hops"`
	Reverse     string      `json:"reverse,omitempty"`
	SharedHops  *int        `json:"shared_hops,omitempty"`
	Summary     jsonSummary `json:"summary"`
	Findings    []Finding   `json:"findings"`
	ExitCode    int         `json:"exit_code"`
}

// AsJSON renders the machine-readable report.
func AsJSON(rep *Report) string {
	findings := rep.Findings
	if findings == nil {
		findings = []Finding{}
	}
	payload := jsonReport{
		Tool: "netpath", Version: version, Trace: rep.TraceFile, Destination: rep.Dest,
		Hops: rep.Hops, Summary: jsonSummary{Critical: rep.Critical, Warnings: rep.Warnings},
		Findings: findings, ExitCode: rep.ExitCode,
	}
	if rep.HasReverse {
		payload.Reverse = rep.ReverseFile
		shared := rep.SharedHops
		payload.SharedHops = &shared
	}
	out, _ := json.MarshalIndent(payload, "", "  ")
	return string(out) + "\n"
}
