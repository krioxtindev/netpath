package main

import (
	"reflect"
	"strings"
	"testing"
)

const cleanTrace = `traceroute to 203.0.113.20 (203.0.113.20), 30 hops max, 60 byte packets
 1  192.168.1.1  0.512 ms  0.488 ms  0.501 ms
 2  198.51.100.9  4.212 ms  4.188 ms  4.221 ms
 3  203.0.113.20  9.877 ms  9.911 ms  9.904 ms
`

func analyzeText(t *testing.T, text string) *Report {
	t.Helper()
	return Analyze(mustParse(t, text), nil, "test.txt", "", false)
}

func analyzeBoth(t *testing.T, fwd, rev string) *Report {
	t.Helper()
	return Analyze(mustParse(t, fwd), mustParse(t, rev), "fwd.txt", "rev.txt", true)
}

func findingsWith(rep *Report, id string) []Finding {
	var out []Finding
	for _, f := range rep.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestAnalyzeCleanTrace(t *testing.T) {
	rep := analyzeText(t, cleanTrace)
	if len(rep.Findings) != 0 || rep.ExitCode != 0 || rep.Critical != 0 || rep.Warnings != 0 {
		t.Fatalf("clean trace reported %+v (exit %d)", rep.Findings, rep.ExitCode)
	}
	if rep.Dest != "203.0.113.20" || rep.Hops != 3 || !rep.Reached || rep.HasReverse || rep.ReverseFile != "" {
		t.Errorf("report header fields: %+v", rep)
	}
	if rep.ReverseHops != 0 || rep.SharedHops != 0 {
		t.Errorf("reverse counters without reverse trace: %+v", rep)
	}
}

func TestAnalyzeFixtureFindings(t *testing.T) {
	rep := analyzeBoth(t, demoForward, demoReverse)
	want := []Finding{
		{"NP002", sevCrit, "hop 7", "routing loop: 198.51.100.9 appears at hops 2 and 7"},
		{"NP003", sevWarn, "hop 3", "3 silent hops in a row (hops 3–5) — probes got no reply"},
		{"NP004", sevWarn, "hop 6", "private address 10.20.30.1 at hop 6 after a public hop — internal routing leaked into the path"},
		{"NP005", sevWarn, "hop 8", "latency jumps +110.5 ms at hop 8 (8.4 ms → 118.9 ms)"},
		{"NP006", sevWarn, "path", "asymmetric route: forward and reverse share no intermediate hops"},
	}
	if !reflect.DeepEqual(rep.Findings, want) {
		t.Fatalf("findings mismatch:\n got %+v\nwant %+v", rep.Findings, want)
	}
	if rep.Critical != 1 || rep.Warnings != 4 || rep.ExitCode != 2 {
		t.Errorf("counts: crit=%d warn=%d exit=%d", rep.Critical, rep.Warnings, rep.ExitCode)
	}
	if rep.Dest != "203.0.113.20" || rep.Hops != 8 || !rep.Reached || !rep.HasReverse {
		t.Errorf("header: %+v", rep)
	}
	if rep.ReverseFile != "rev.txt" || rep.ReverseHops != 5 || rep.SharedHops != 0 {
		t.Errorf("reverse fields: %+v", rep)
	}
}

func TestAnalyzeFixtureForwardOnly(t *testing.T) {
	rep := analyzeText(t, demoForward)
	if rep.HasReverse {
		t.Errorf("HasReverse should be false")
	}
	want := []string{"NP002", "NP003", "NP004", "NP005"}
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.ID)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("finding IDs = %v, want %v", got, want)
	}
	if rep.Critical != 1 || rep.Warnings != 3 || rep.ExitCode != 2 {
		t.Errorf("counts: %+v", rep)
	}
}

func TestLoopRule(t *testing.T) {
	t.Run("three appearances", func(t *testing.T) {
		text := `traceroute to 203.0.113.20 (203.0.113.20), 30 hops max
 1  198.51.100.9  1.0 ms
 2  198.51.100.10  2.0 ms
 3  198.51.100.9  3.0 ms
 4  198.51.100.10  4.0 ms
 5  198.51.100.9  5.0 ms
 6  203.0.113.20  6.0 ms
`
		rep := analyzeText(t, text)
		got := findingsWith(rep, "NP002")
		if len(got) != 2 {
			t.Fatalf("loop findings = %+v", got)
		}
		// Sorted by the hop where the loop is detected again.
		if got[0].Title != "routing loop: 198.51.100.10 appears at hops 2 and 4" || got[0].Ref != "hop 4" || got[0].Severity != sevCrit {
			t.Errorf("first loop = %+v", got[0])
		}
		if got[1].Title != "routing loop: 198.51.100.9 appears at hops 1, 3 and 5" || got[1].Ref != "hop 5" {
			t.Errorf("second loop = %+v", got[1])
		}
		if rep.ExitCode != 2 {
			t.Errorf("exit = %d, want 2", rep.ExitCode)
		}
	})

	t.Run("address seen twice on the same hop is not a loop", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1 (10.0.0.1) 4.0 ms 10.0.0.1 5.0 ms\n 2  203.0.113.20  6.0 ms\n"
		if got := findingsWith(analyzeText(t, text), "NP002"); len(got) != 0 {
			t.Errorf("false loop: %+v", got)
		}
	})

	t.Run("destination repeating is a loop too", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  203.0.113.20  1.0 ms\n 2  198.51.100.9  2.0 ms\n 3  203.0.113.20  3.0 ms\n"
		rep := analyzeText(t, text)
		got := findingsWith(rep, "NP002")
		if len(got) != 1 || got[0].Title != "routing loop: 203.0.113.20 appears at hops 1 and 3" {
			t.Errorf("loop = %+v", got)
		}
		if rep.ExitCode != 2 {
			t.Fatalf("exit = %d", rep.ExitCode)
		}
	})
}

func TestSilentRunRule(t *testing.T) {
	makeTrace := func(body string) string {
		return "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n" + body + " 9  203.0.113.20  9.0 ms\n"
	}
	if got := findingsWith(analyzeText(t, makeTrace(" 1  198.51.100.9  1.0 ms\n 2  * * *\n 3  * * *\n")), "NP003"); len(got) != 0 {
		t.Errorf("two silent hops should not warn: %+v", got)
	}

	three := analyzeText(t, makeTrace(" 1  198.51.100.9  1.0 ms\n 2  * * *\n 3  * * *\n 4  * * *\n"))
	got := findingsWith(three, "NP003")
	if len(got) != 1 || got[0].Ref != "hop 2" || got[0].Severity != sevWarn {
		t.Fatalf("three silent hops: %+v", got)
	}
	if got[0].Title != "3 silent hops in a row (hops 2–4) — probes got no reply" {
		t.Errorf("title = %q", got[0].Title)
	}
	if three.ExitCode != 1 || three.Critical != 0 || three.Warnings != 1 {
		t.Errorf("exit/counts: %+v", three)
	}

	// A partial reply ends the run; a longer run reports its full length.
	twoRuns := analyzeText(t, makeTrace(" 1  * * *\n 2  * * *\n 3  198.51.100.9  2.0 ms\n 4  * * *\n 5  * * *\n 6  * * *\n 7  * * *\n"))
	got = findingsWith(twoRuns, "NP003")
	if len(got) != 1 || got[0].Title != "4 silent hops in a row (hops 4–7) — probes got no reply" {
		t.Fatalf("two runs: %+v", got)
	}

	twoSeparate := analyzeText(t, makeTrace(" 1  * * *\n 2  * * *\n 3  * * *\n 4  198.51.100.9  2.0 ms\n 5  * * *\n 6  * * *\n 7  * * *\n"))
	got = findingsWith(twoSeparate, "NP003")
	if len(got) != 2 || got[0].Ref != "hop 1" || got[1].Ref != "hop 5" {
		t.Errorf("separate runs: %+v", got)
	}

	// A hop with a partial reply and one with an ICMP marker are not silent.
	notSilent := analyzeText(t, makeTrace(" 1  * 198.51.100.9  2.0 ms\n 2  * * *\n 3  198.51.100.10 !H\n 4  * * *\n"))
	if got := findingsWith(notSilent, "NP003"); len(got) != 0 {
		t.Errorf("partial/marker hops counted as silent: %+v", got)
	}
}

func TestAddrKind(t *testing.T) {
	cases := map[string]string{
		"10.0.0.1":        "private",
		"10.255.255.255":  "private",
		"172.16.0.1":      "private",
		"172.31.255.254":  "private",
		"172.32.0.1":      "public",
		"172.15.0.1":      "public",
		"192.168.1.1":     "private",
		"192.169.1.1":     "public",
		"169.254.1.1":     "private",
		"100.64.0.1":      "cgnat",
		"100.127.255.255": "cgnat",
		"100.63.255.255":  "public",
		"100.128.0.1":     "public",
		"127.0.0.1":       "loopback",
		"198.51.100.9":    "public",
		"203.0.113.20":    "public",
		"::1":             "loopback",
		"fc00::1":         "private",
		"fd12:3456::1":    "private",
		"fe80::1":         "private",
		"2001:db8::20":    "public",
		"not-an-ip":       "public",
	}
	for addr, want := range cases {
		if got := addrKind(addr); got != want {
			t.Errorf("addrKind(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestPrivateLeakRule(t *testing.T) {
	t.Run("cgnat after public", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  100.64.12.6  2.0 ms\n 3  203.0.113.20  3.0 ms\n"
		rep := analyzeText(t, text)
		got := findingsWith(rep, "NP004")
		if len(got) != 1 || got[0].Ref != "hop 2" || got[0].Title != "CGNAT address 100.64.12.6 at hop 2 after a public hop — internal routing leaked into the path" {
			t.Fatalf("cgnat leak: %+v", got)
		}
		if rep.ExitCode != 1 {
			t.Errorf("exit = %d, want 1", rep.ExitCode)
		}
	})

	t.Run("private addresses before any public hop are fine", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  192.168.1.1  1.0 ms\n 2  10.0.0.1  2.0 ms\n 3  100.64.0.1  2.5 ms\n 4  203.0.113.20  3.0 ms\n"
		if got := findingsWith(analyzeText(t, text), "NP004"); len(got) != 0 {
			t.Errorf("private prefix flagged: %+v", got)
		}
	})

	t.Run("several leaks are reported separately", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  10.0.0.1  2.0 ms\n 3  198.51.100.10  3.0 ms\n 4  172.16.5.5  4.0 ms\n 5  203.0.113.20  5.0 ms\n"
		rep := analyzeText(t, text)
		got := findingsWith(rep, "NP004")
		if len(got) != 2 || got[0].Ref != "hop 2" || got[1].Ref != "hop 4" {
			t.Fatalf("multiple leaks: %+v", got)
		}
		if got[1].Title != "private address 172.16.5.5 at hop 4 after a public hop — internal routing leaked into the path" {
			t.Errorf("second leak title = %q", got[1].Title)
		}
	})

	t.Run("ipv6 ula after a public v6 hop", func(t *testing.T) {
		text := "traceroute6 to 2001:db8::20 (2001:db8::20), 30 hops max\n 1  2001:db8:1::1  1.0 ms\n 2  fd12:3456::1  2.0 ms\n 3  2001:db8::20  3.0 ms\n"
		got := findingsWith(analyzeText(t, text), "NP004")
		if len(got) != 1 || got[0].Title != "private address fd12:3456::1 at hop 2 after a public hop — internal routing leaked into the path" {
			t.Errorf("v6 leak: %+v", got)
		}
	})

	t.Run("loopback does not count as public", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  127.0.0.1  1.0 ms\n 2  10.0.0.1  2.0 ms\n 3  203.0.113.20  3.0 ms\n"
		if got := findingsWith(analyzeText(t, text), "NP004"); len(got) != 0 {
			t.Errorf("loopback treated as public: %+v", got)
		}
	})

	t.Run("one address of the hop is enough", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  10.0.0.1 (10.0.0.1) 2.0 ms 203.0.113.20 3.0 ms\n"
		got := findingsWith(analyzeText(t, text), "NP004")
		if len(got) != 1 || got[0].Ref != "hop 2" {
			t.Errorf("mixed hop leak: %+v", got)
		}
	})
}

func TestLatencyJumpRule(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		want  string
		found bool
	}{
		{"below threshold", " 1  198.51.100.9  10.0 ms  10.5 ms\n 2  203.0.113.20  109.9 ms\n", "", false},
		{"exactly at threshold", " 1  198.51.100.9  10.0 ms\n 2  203.0.113.20  110.0 ms\n", "", false},
		{"above threshold", " 1  198.51.100.9  10.0 ms\n 2  203.0.113.20  110.1 ms\n", "latency jumps +100.1 ms at hop 2 (10.0 ms → 110.1 ms)", true},
		{"fastest probe is used", " 1  198.51.100.9  10.0 ms\n 2  203.0.113.20  250.0 ms  120.0 ms  130.0 ms\n", "latency jumps +110.0 ms at hop 2 (10.0 ms → 120.0 ms)", true},
		{"silent hops are skipped", " 1  198.51.100.9  5.0 ms\n 2  * * *\n 3  * * *\n 4  203.0.113.20  120.0 ms\n", "latency jumps +115.0 ms at hop 4 (5.0 ms → 120.0 ms)", true},
		{"first responding hop sets the baseline", " 1  * * *\n 2  198.51.100.9  500.0 ms\n 3  203.0.113.20  510.0 ms\n", "", false},
		{"drop is not a jump", " 1  198.51.100.9  300.0 ms\n 2  203.0.113.20  20.0 ms\n", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n" + tc.body
			got := findingsWith(analyzeText(t, text), "NP005")
			if !tc.found {
				if len(got) != 0 {
					t.Fatalf("unexpected jump: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Title != tc.want || got[0].Severity != sevWarn {
				t.Fatalf("jump finding = %+v, want title %q", got, tc.want)
			}
		})
	}

	t.Run("two jumps are both reported and the baseline moves", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  10.0 ms\n 2  198.51.100.10  120.0 ms\n 3  198.51.100.11  130.0 ms\n 4  203.0.113.20  240.0 ms\n"
		got := findingsWith(analyzeText(t, text), "NP005")
		if len(got) != 2 || got[0].Ref != "hop 2" || got[1].Ref != "hop 4" {
			t.Fatalf("jumps: %+v", got)
		}
		if got[1].Title != "latency jumps +110.0 ms at hop 4 (130.0 ms → 240.0 ms)" {
			t.Errorf("second jump title = %q", got[1].Title)
		}
	})
}

func TestReachabilityRule(t *testing.T) {
	t.Run("icmp marker", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  198.51.100.7  2.0 ms\n 3  198.51.100.8 !H  3.0 ms\n 4  198.51.100.7  4.0 ms\n"
		rep := analyzeText(t, text)
		if rep.Reached {
			t.Errorf("Reached should be false")
		}
		got := findingsWith(rep, "NP001")
		if len(got) != 1 || got[0].Ref != "hop 3" || got[0].Severity != sevCrit {
			t.Fatalf("marker finding = %+v", got)
		}
		if got[0].Title != "destination 203.0.113.20 not reached: 198.51.100.8 returned !H at hop 3" {
			t.Errorf("title = %q", got[0].Title)
		}
		if rep.ExitCode != 2 {
			t.Errorf("exit = %d", rep.ExitCode)
		}
	})

	t.Run("marker without address", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  !N\n"
		got := findingsWith(analyzeText(t, text), "NP001")
		if len(got) != 1 || got[0].Title != "destination 203.0.113.20 not reached: a hop returned !N at hop 2" {
			t.Errorf("marker finding = %+v", got)
		}
	})

	t.Run("dest never appears, last responder named", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  198.51.100.10  2.0 ms\n 3  * * *\n"
		rep := analyzeText(t, text)
		got := findingsWith(rep, "NP001")
		if len(got) != 1 || got[0].Ref != "hop 2" {
			t.Fatalf("unreached finding = %+v", got)
		}
		if got[0].Title != "destination 203.0.113.20 never reached — last responding hop is 198.51.100.10 (hop 2)" {
			t.Errorf("title = %q", got[0].Title)
		}
		if got[0].Severity != sevCrit || rep.Reached {
			t.Errorf("finding/reached: %+v %v", got[0], rep.Reached)
		}
	})

	t.Run("nothing answers at all", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  * * *\n 2  * * *\n 3  * * *\n"
		rep := analyzeText(t, text)
		got := findingsWith(rep, "NP001")
		if len(got) != 1 || got[0].Ref != "path" || got[0].Title != "destination 203.0.113.20 never reached — no hop answered" {
			t.Fatalf("all silent finding = %+v", got)
		}
		if silent := findingsWith(rep, "NP003"); len(silent) != 1 {
			t.Errorf("silent run should also be reported: %+v", silent)
		}
		// critical sorts before the warning
		if rep.Findings[0].ID != "NP001" || rep.Critical != 1 || rep.Warnings != 1 || rep.ExitCode != 2 {
			t.Errorf("order/counts: %+v", rep)
		}
	})

	t.Run("reached only when the destination address itself answers", func(t *testing.T) {
		text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  203.0.113.21  2.0 ms\n"
		rep := analyzeText(t, text)
		if rep.Reached {
			t.Errorf("neighbour address must not count as reaching the destination")
		}
		if len(findingsWith(rep, "NP001")) != 1 {
			t.Errorf("expected NP001")
		}
	})
}

func TestAsymmetryRule(t *testing.T) {
	t.Run("shared hop suppresses the warning", func(t *testing.T) {
		fwd := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  198.51.100.10  2.0 ms\n 3  203.0.113.20  3.0 ms\n"
		rev := "traceroute to 10.10.11.103 (10.10.11.103), 30 hops max\n 1  198.51.100.10  1.0 ms\n 2  10.10.11.103  2.0 ms\n"
		rep := analyzeBoth(t, fwd, rev)
		if got := findingsWith(rep, "NP006"); len(got) != 0 {
			t.Errorf("shared hop flagged: %+v", got)
		}
		if !rep.HasReverse || rep.SharedHops != 1 || rep.ReverseHops != 2 || rep.ExitCode != 0 {
			t.Errorf("report fields: %+v", rep)
		}
	})

	t.Run("destination addresses do not count as shared", func(t *testing.T) {
		// The reverse trace starts by answering from the forward destination.
		// That address must not be counted as a shared intermediate hop; the
		// one genuinely shared hop keeps the warning away.
		fwd := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  203.0.113.20  2.0 ms\n"
		rev := "traceroute to 10.10.11.103 (10.10.11.103), 30 hops max\n 1  203.0.113.20  1.0 ms\n 2  198.51.100.9  1.5 ms\n 3  10.10.11.103  2.0 ms\n"
		rep := analyzeBoth(t, fwd, rev)
		if got := findingsWith(rep, "NP006"); len(got) != 0 {
			t.Errorf("symmetric path flagged: %+v", got)
		}
		if rep.SharedHops != 1 {
			t.Errorf("shared = %d, want 1", rep.SharedHops)
		}

		// With nothing in common the warning fires and the count stays at 0.
		rev2 := "traceroute to 10.10.11.103 (10.10.11.103), 30 hops max\n 1  203.0.113.20  1.0 ms\n 2  10.10.11.103  2.0 ms\n"
		rep = analyzeBoth(t, fwd, rev2)
		if len(findingsWith(rep, "NP006")) != 1 || rep.SharedHops != 0 {
			t.Errorf("dest address counted as shared: %+v", rep)
		}
	})

	t.Run("direct reverse with no intermediate hops is not flagged", func(t *testing.T) {
		fwd := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  203.0.113.20  2.0 ms\n"
		rev := "traceroute to 10.10.11.103 (10.10.11.103), 30 hops max\n 1  10.10.11.103  1.0 ms\n"
		rep := analyzeBoth(t, fwd, rev)
		if got := findingsWith(rep, "NP006"); len(got) != 0 {
			t.Errorf("direct return path flagged: %+v", got)
		}
	})

	t.Run("reverse file label is kept even when identical", func(t *testing.T) {
		rep := Analyze(mustParse(t, cleanTrace), mustParse(t, cleanTrace), "fwd.txt", "rev.txt", true)
		if rep.ReverseFile != "rev.txt" || rep.ReverseHops != 3 || rep.SharedHops != 2 {
			t.Errorf("reverse fields: %+v", rep)
		}
	})
}

func TestSortingAndExitCodes(t *testing.T) {
	// Warnings only -> exit 1, ordered by hop with path-level last.
	warnOnly := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  * * *\n 3  * * *\n 4  * * *\n 5  203.0.113.20  150.0 ms\n"
	rep := analyzeText(t, warnOnly)
	if rep.ExitCode != 1 || rep.Critical != 0 || rep.Warnings != 2 {
		t.Fatalf("warning-only report: %+v", rep)
	}
	if rep.Findings[0].ID != "NP003" || rep.Findings[0].Ref != "hop 2" || rep.Findings[1].ID != "NP005" || rep.Findings[1].Ref != "hop 5" {
		t.Errorf("warning order: %+v", rep.Findings)
	}

	// Criticals sort before warnings regardless of hop, and within a severity
	// issues are ordered by hop number (numeric, not string).
	mixed := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n" +
		" 1  198.51.100.9  1.0 ms\n" +
		" 2  * * *\n" +
		" 3  * * *\n" +
		" 4  * * *\n" +
		" 5  10.0.0.1  5.0 ms\n" +
		" 6  198.51.100.9  6.0 ms\n" +
		" 7  198.51.100.9  7.0 ms\n" +
		" 8  198.51.100.8 !H\n"
	rep = analyzeText(t, mixed)
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Severity+" "+f.Ref+" "+f.ID)
	}
	want := []string{"CRIT hop 7 NP002", "CRIT hop 8 NP001", "WARN hop 2 NP003", "WARN hop 5 NP004"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	if rep.Critical != 2 || rep.Warnings != 2 || rep.ExitCode != 2 {
		t.Errorf("counts: %+v", rep)
	}
}

func TestHelpers(t *testing.T) {
	if plural(1, "hop") != "1 hop" || plural(0, "hop") != "0 hops" || plural(2, "warning") != "2 warnings" {
		t.Errorf("plural misbehaves")
	}
	if joinHops([]int{2}) != "2" || joinHops([]int{2, 7}) != "2 and 7" || joinHops([]int{1, 3, 5}) != "1, 3 and 5" {
		t.Errorf("joinHops misbehaves")
	}
	if minFloat([]float64{3.5}) != 3.5 || minFloat([]float64{5, 2.5, 4}) != 2.5 {
		t.Errorf("minFloat misbehaves")
	}
	if ref(4) != "hop 4" {
		t.Errorf("ref misbehaves")
	}
	if !strings.HasPrefix("hop 4", "hop ") {
		t.Errorf("sanity")
	}
}
