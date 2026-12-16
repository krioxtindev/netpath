package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

func stripANSI(s string) string { return ansiRE.ReplaceAllString(s, "") }

func demoReport(t *testing.T) *Report {
	t.Helper()
	return Analyze(mustParse(t, demoForward), mustParse(t, demoReverse), demoForwardLabel, demoReverseLabel, true)
}

func assertWidths(t *testing.T, lines []string, limit int) {
	t.Helper()
	for i, ln := range lines {
		if n := utf8.RuneCountInString(ln); n > limit {
			t.Errorf("line %d is %d columns (limit %d): %q", i, n, limit, ln)
		}
	}
}

func header(meta string) string {
	return "   FINDINGS" + strings.Repeat(" ", rightEdge-11-utf8.RuneCountInString(meta)) + meta
}

func TestRenderFixtureLayout(t *testing.T) {
	rep := demoReport(t)
	out := Render(rep, false)
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("plain render contains escape codes")
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 16 {
		t.Fatalf("line count = %d, want 16:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	assertWidths(t, lines, 101)
	rule := " " + strings.Repeat("─", 100)

	want := map[int]string{
		0:  " netpath 1.0.0  traceroute path analyser                                                path analysis",
		1:  rule,
		2:  " trace       fixtures/forward.txt · 203.0.113.20 · 8 hops · reached",
		3:  " reverse     fixtures/reverse.txt · 5 hops · 0 shared with forward",
		4:  " rules       loops · silent runs ≥3 hops · private leaks · latency jumps >100 ms · asymmetry",
		5:  " result      1 critical · 4 warnings",
		6:  rule,
		7:  header("1 critical · 4 warnings"),
		8:  "   CRIT  NP002 hop 7      routing loop: 198.51.100.9 appears at hops 2 and 7",
		9:  "   WARN  NP003 hop 3      3 silent hops in a row (hops 3–5) — probes got no reply",
		10: "   WARN  NP004 hop 6      private address 10.20.30.1 at hop 6 after a public hop — internal",
		11: strings.Repeat(" ", 27) + "routing leaked into the path",
		12: "   WARN  NP005 hop 8      latency jumps +110.5 ms at hop 8 (8.4 ms → 118.9 ms)",
		13: "   WARN  NP006 path       asymmetric route: forward and reverse share no intermediate hops",
		14: rule,
		15: " verdict     1 critical · 4 warnings — fix the routing loop before the next change window · exit 2",
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("line %d:\n got %q\nwant %q", i, lines[i], w)
		}
	}
	if n := utf8.RuneCountInString(lines[0]); n != 101 {
		t.Errorf("title width = %d, want 101", n)
	}
	if n := utf8.RuneCountInString(lines[7]); n != 97 {
		t.Errorf("findings header width = %d, want 97", n)
	}
}

func TestRenderColours(t *testing.T) {
	rep := demoReport(t)
	plain := Render(rep, false)
	coloured := Render(rep, true)
	if stripANSI(coloured) != plain {
		t.Fatalf("colour output differs from plain output once escapes are stripped")
	}
	for _, code := range []string{
		"\x1b[1;36m netpath 1.0.0", "\x1b[31;1mCRIT", "\x1b[33;1mWARN",
		"\x1b[31;1m1 critical", "\x1b[33;1m4 warnings", "\x1b[31;1m1 critical · 4 warnings — fix",
	} {
		if !strings.Contains(coloured, code) {
			t.Errorf("colour output missing %q", code)
		}
	}
}

func TestRenderCleanReport(t *testing.T) {
	rep := analyzeText(t, cleanTrace)
	rep.TraceFile = "fixtures/forward.txt"
	lines := strings.Split(strings.TrimSuffix(Render(rep, false), "\n"), "\n")
	if len(lines) != 10 {
		t.Fatalf("clean report has %d lines, want 10:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	assertWidths(t, lines, 101)
	checks := map[int]string{
		2: " trace       fixtures/forward.txt · 203.0.113.20 · 3 hops · reached",
		3: " rules       loops · silent runs ≥3 hops · private leaks · latency jumps >100 ms · asymmetry",
		4: " result      0 critical · 0 warnings",
		6: header("0 critical · 0 warnings"),
		7: " No findings: every hop answered, no loops, no private leaks after public hops, no latency jumps.",
		9: " verdict     path is clean — every hop answered, no loops, no leaks, no latency spikes · exit 0",
	}
	for i, w := range checks {
		if lines[i] != w {
			t.Errorf("line %d:\n got %q\nwant %q", i, lines[i], w)
		}
	}
}

func TestRenderWarningOnlyReport(t *testing.T) {
	text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max, 60 byte packets\n 1  198.51.100.9  4.212 ms  4.188 ms  4.221 ms\n 2  * * *\n 3  * * *\n 4  * * *\n 5  203.0.113.20  9.877 ms  9.911 ms  9.904 ms\n"
	rep := analyzeText(t, text)
	rep.TraceFile = "hop-timeout.txt"
	lines := strings.Split(strings.TrimSuffix(Render(rep, false), "\n"), "\n")
	if len(lines) != 10 {
		t.Fatalf("warning-only report has %d lines, want 10:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	assertWidths(t, lines, 101)
	if lines[2] != " trace       hop-timeout.txt · 203.0.113.20 · 5 hops · reached" {
		t.Errorf("trace line = %q", lines[2])
	}
	if strings.HasPrefix(lines[3], " reverse") {
		t.Errorf("reverse line should be absent without --reverse: %q", lines[3])
	}
	if lines[4] != " result      0 critical · 1 warning" {
		t.Errorf("result line = %q", lines[4])
	}
	if lines[6] != header("0 critical · 1 warning") {
		t.Errorf("findings header = %q", lines[6])
	}
	if lines[7] != "   WARN  NP003 hop 2      3 silent hops in a row (hops 2–4) — probes got no reply" {
		t.Errorf("finding line = %q", lines[7])
	}
	if lines[9] != " verdict     1 warning · 0 critical — review the path when convenient · exit 1" {
		t.Errorf("verdict line = %q", lines[9])
	}
}

func TestRenderForwardOnlyFixture(t *testing.T) {
	rep := analyzeText(t, demoForward)
	lines := strings.Split(strings.TrimSuffix(Render(rep, false), "\n"), "\n")
	assertWidths(t, lines, 101)
	if len(lines) != 14 {
		t.Fatalf("forward-only fixture report has %d lines, want 14:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	if lines[3] != " rules       loops · silent runs ≥3 hops · private leaks · latency jumps >100 ms · asymmetry" {
		t.Errorf("rules line = %q", lines[3])
	}
	if lines[4] != " result      1 critical · 3 warnings" {
		t.Errorf("result line = %q", lines[4])
	}
	last := lines[len(lines)-1]
	if !strings.Contains(last, "1 critical · 3 warnings — fix the routing loop") {
		t.Errorf("verdict = %q", last)
	}
}

func TestRenderUnreachedTraceState(t *testing.T) {
	text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  198.51.100.8 !H  2.0 ms\n"
	rep := analyzeText(t, text)
	rep.TraceFile = "blocked.txt"
	lines := strings.Split(strings.TrimSuffix(Render(rep, false), "\n"), "\n")
	assertWidths(t, lines, 101)
	if lines[2] != " trace       blocked.txt · 203.0.113.20 · 2 hops · not reached" {
		t.Errorf("trace line = %q", lines[2])
	}
}

func TestRenderTrimsLongPathsAndWrapsLongTitles(t *testing.T) {
	rep := &Report{
		TraceFile:   "/var/tmp/" + strings.Repeat("captures-2026/", 8) + "forward.txt",
		ReverseFile: "/var/tmp/" + strings.Repeat("captures-2026/", 8) + "reverse.txt",
		HasReverse:  true,
		Dest:        "203.0.113.20",
		Hops:        42,
		ReverseHops: 7,
		SharedHops:  3,
		Reached:     true,
		Findings: []Finding{{
			ID: "NP002", Severity: sevCrit, Ref: "hop 12",
			Title: "routing loop: 198.51.100.9 appears at hops " + strings.Repeat("2, 4, 6, 8 and ", 6) + "12",
		}},
		Critical: 1, ExitCode: 2,
	}
	lines := strings.Split(strings.TrimSuffix(Render(rep, false), "\n"), "\n")
	assertWidths(t, lines, 101)
	if !strings.HasPrefix(lines[2], " trace       …") || !strings.HasSuffix(lines[2], "forward.txt · 203.0.113.20 · 42 hops · reached") {
		t.Errorf("long trace path not trimmed: %q", lines[2])
	}
	if !strings.HasPrefix(lines[3], " reverse     …") || !strings.HasSuffix(lines[3], "reverse.txt · 7 hops · 3 shared with forward") {
		t.Errorf("long reverse path not trimmed: %q", lines[3])
	}
	if !strings.Contains(lines[8], "routing loop: 198.51.100.9 appears at hops") {
		t.Errorf("first finding line = %q", lines[8])
	}
	for _, cont := range lines[9 : len(lines)-2] {
		if !strings.HasPrefix(cont, strings.Repeat(" ", 27)) {
			t.Errorf("continuation line lacks hanging indent: %q", cont)
		}
	}
}

func TestAsJSON(t *testing.T) {
	rep := demoReport(t)
	out := AsJSON(rep)
	if !strings.HasSuffix(out, "\n") || strings.Contains(out, "\x1b[") {
		t.Fatalf("JSON output should end with a newline and contain no escapes")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got["tool"] != "netpath" || got["version"] != version || got["trace"] != demoForwardLabel {
		t.Errorf("header fields: %v %v %v", got["tool"], got["version"], got["trace"])
	}
	if got["destination"] != "203.0.113.20" || got["hops"].(float64) != 8 || got["exit_code"].(float64) != 2 {
		t.Errorf("trace fields: %v %v %v", got["destination"], got["hops"], got["exit_code"])
	}
	if got["reverse"] != demoReverseLabel || got["shared_hops"].(float64) != 0 {
		t.Errorf("reverse fields: %v %v", got["reverse"], got["shared_hops"])
	}
	summary := got["summary"].(map[string]any)
	if summary["critical"].(float64) != 1 || summary["warnings"].(float64) != 4 {
		t.Errorf("summary = %v", summary)
	}
	findings := got["findings"].([]any)
	if len(findings) != 5 {
		t.Fatalf("findings = %d", len(findings))
	}
	first := findings[0].(map[string]any)
	if first["id"] != "NP002" || first["severity"] != "CRIT" || first["ref"] != "hop 7" {
		t.Errorf("first finding = %v", first)
	}
	if !strings.Contains(out, "\"critical\": 1") || !strings.Contains(out, "routing loop") {
		t.Errorf("unexpected JSON formatting:\n%s", out)
	}
}

func TestAsJSONWithoutReverse(t *testing.T) {
	rep := analyzeText(t, cleanTrace)
	rep.TraceFile = "clean.txt"
	out := AsJSON(rep)
	if strings.Contains(out, "\"reverse\"") || strings.Contains(out, "\"shared_hops\"") {
		t.Errorf("reverse keys should be omitted without a reverse trace:\n%s", out)
	}
	if !strings.Contains(out, "\"findings\": []") || !strings.Contains(out, "\"exit_code\": 0") {
		t.Errorf("clean JSON:\n%s", out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got["trace"] != "clean.txt" || got["hops"].(float64) != 3 {
		t.Errorf("unexpected clean JSON: %v", got)
	}

	withReverse := Analyze(mustParse(t, demoForward), mustParse(t, demoReverse), "f.txt", "r.txt", true)
	out = AsJSON(withReverse)
	if !strings.Contains(out, "\"reverse\": \"r.txt\"") || !strings.Contains(out, "\"shared_hops\": 0") {
		t.Errorf("reverse keys missing:\n%s", out)
	}
}

func TestFormattingHelpers(t *testing.T) {
	if truncate("abcdef", 4) != "abc…" || truncate("abc", 4) != "abc" || truncate("", 3) != "" {
		t.Errorf("truncate misbehaves")
	}
	if padRight("ab", 5) != "ab   " || padRight("abcdef", 3) != "abcdef" {
		t.Errorf("padRight misbehaves")
	}
	if got := wrapHanging("", 10, 10, 2); len(got) != 1 || got[0] != "" {
		t.Errorf("wrapHanging empty = %q", got)
	}
	if got := wrapHanging("one two three four", 12, 8, 4); strings.Join(got, "|") != "one two|    three|    four" {
		t.Errorf("wrapHanging = %q", got)
	}
	if got := wrapHanging("abcdefghijkl", 10, 6, 2); strings.Join(got, "|") != "abcdefghij|  kl" {
		t.Errorf("wrapHanging long word = %q", got)
	}
	if got := wrapHanging("abcdefghij", 6, 4, 2); strings.Join(got, "|") != "abcdefgh|  ij" {
		t.Errorf("wrapHanging floor = %q", got)
	}
}
