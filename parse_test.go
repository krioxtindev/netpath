package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func mustParse(t *testing.T, text string) *Trace {
	t.Helper()
	tr, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	return tr
}

func TestParseFixtureForward(t *testing.T) {
	tr := mustParse(t, demoForward)
	if tr.Dest != "203.0.113.20" {
		t.Fatalf("dest = %q", tr.Dest)
	}
	if len(tr.Hops) != 8 {
		t.Fatalf("hops = %d, want 8", len(tr.Hops))
	}
	for i, h := range tr.Hops {
		if h.Number != i+1 {
			t.Errorf("hop %d has number %d", i, h.Number)
		}
	}
	first := tr.Hops[0]
	if !reflect.DeepEqual(first.Addresses, []string{"10.10.11.1"}) || len(first.RTTs) != 3 || first.RTTs[0] != 0.512 || first.Timeouts != 0 {
		t.Errorf("hop 1 = %+v", first)
	}
	for _, idx := range []int{2, 3, 4} {
		h := tr.Hops[idx]
		if len(h.Addresses) != 0 || len(h.RTTs) != 0 || h.Timeouts != 3 || len(h.Markers) != 0 {
			t.Errorf("hop %d = %+v", h.Number, h)
		}
	}
	if !reflect.DeepEqual(tr.Hops[5].Addresses, []string{"10.20.30.1"}) || len(tr.Hops[5].RTTs) != 3 {
		t.Errorf("hop 6 = %+v", tr.Hops[5])
	}
	if !reflect.DeepEqual(tr.Hops[6].Addresses, []string{"198.51.100.9"}) {
		t.Errorf("hop 7 = %+v", tr.Hops[6])
	}
	last := tr.Hops[7]
	if !reflect.DeepEqual(last.Addresses, []string{"203.0.113.20"}) || len(last.RTTs) != 3 || last.RTTs[0] != 118.904 {
		t.Errorf("hop 8 = %+v", last)
	}
}

func TestParseFixtureReverse(t *testing.T) {
	tr := mustParse(t, demoReverse)
	if tr.Dest != "10.10.11.103" {
		t.Fatalf("dest = %q", tr.Dest)
	}
	if len(tr.Hops) != 5 {
		t.Fatalf("hops = %d, want 5", len(tr.Hops))
	}
	if !reflect.DeepEqual(tr.Hops[1].Addresses, []string{"100.64.12.6"}) {
		t.Errorf("hop 2 = %+v", tr.Hops[1])
	}
	if !reflect.DeepEqual(tr.Hops[4].Addresses, []string{"10.10.11.103"}) {
		t.Errorf("hop 5 = %+v", tr.Hops[4])
	}
}

func TestParseNamesMarkersAndMPLS(t *testing.T) {
	text := `traceroute to 203.0.113.20 (203.0.113.20), 30 hops max, 60 byte packets
 1  gw.home (192.168.1.1)  1.204 ms  1.188 ms  1.221 ms
 2  * 198.51.100.7  3.204 ms  3.188 ms
 3  198.51.100.9 !H
 4  198.51.100.10  5.004 ms MPLS:L=100,E=0,S=1,T=1  5.104 ms  5.204 ms
 5  198.51.100.11  9.004 ms  9.104 ms  *
`
	tr := mustParse(t, text)
	if len(tr.Hops) != 5 {
		t.Fatalf("hops = %d", len(tr.Hops))
	}
	h1 := tr.Hops[0]
	if !reflect.DeepEqual(h1.Addresses, []string{"192.168.1.1"}) || len(h1.RTTs) != 3 {
		t.Errorf("hop 1 = %+v", h1)
	}
	h2 := tr.Hops[1]
	if h2.Timeouts != 1 || !reflect.DeepEqual(h2.Addresses, []string{"198.51.100.7"}) || len(h2.RTTs) != 2 {
		t.Errorf("hop 2 = %+v", h2)
	}
	h3 := tr.Hops[2]
	if !reflect.DeepEqual(h3.Addresses, []string{"198.51.100.9"}) || !reflect.DeepEqual(h3.Markers, []string{"!H"}) || len(h3.RTTs) != 0 || h3.Timeouts != 0 {
		t.Errorf("hop 3 = %+v", h3)
	}
	h4 := tr.Hops[3]
	if !reflect.DeepEqual(h4.Addresses, []string{"198.51.100.10"}) || len(h4.RTTs) != 3 || h4.Timeouts != 0 {
		t.Errorf("hop 4 = %+v", h4)
	}
	h5 := tr.Hops[4]
	if len(h5.RTTs) != 2 || h5.Timeouts != 1 {
		t.Errorf("hop 5 = %+v", h5)
	}
}

func TestParseMidHopRouteChangeAndCommas(t *testing.T) {
	text := "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n" +
		" 1  10.0.0.1, 4.0 ms 10.0.0.2 (10.0.0.2) 5.0 ms 10.0.0.1 6.0 ms\n"
	tr := mustParse(t, text)
	h := tr.Hops[0]
	if !reflect.DeepEqual(h.Addresses, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Errorf("addresses = %v", h.Addresses)
	}
	if len(h.RTTs) != 3 || h.RTTs[0] != 4.0 || h.RTTs[1] != 5.0 {
		t.Errorf("rtts = %v", h.RTTs)
	}
}

func TestParseTraceroute6(t *testing.T) {
	text := `traceroute6 to 2001:db8::20 (2001:db8::20), 30 hops max, 60 byte packets
 1  2001:db8:1::1  1.104 ms  1.088 ms  1.131 ms
 2  * * *
 3  2001:db8::20  8.404 ms  8.388 ms  8.411 ms
`
	tr := mustParse(t, text)
	if tr.Dest != "2001:db8::20" {
		t.Fatalf("dest = %q", tr.Dest)
	}
	if len(tr.Hops) != 3 {
		t.Fatalf("hops = %d", len(tr.Hops))
	}
	if !reflect.DeepEqual(tr.Hops[0].Addresses, []string{"2001:db8:1::1"}) {
		t.Errorf("hop 1 = %+v", tr.Hops[0])
	}
	if tr.Hops[1].Timeouts != 3 || len(tr.Hops[1].RTTs) != 0 {
		t.Errorf("hop 2 = %+v", tr.Hops[1])
	}
	if !reflect.DeepEqual(tr.Hops[2].Addresses, []string{"2001:db8::20"}) {
		t.Errorf("hop 3 = %+v", tr.Hops[2])
	}
}

func TestParseDestinationForms(t *testing.T) {
	cases := []struct {
		header string
		want   string
	}{
		{"traceroute to 203.0.113.20 (203.0.113.20), 30 hops max, 60 byte packets", "203.0.113.20"},
		{"traceroute to example.org (203.0.113.20), 30 hops max", "203.0.113.20"},
		{"traceroute to 203.0.113.20, 30 hops max, 60 byte packets", "203.0.113.20"},
	}
	for _, tc := range cases {
		tr := mustParse(t, tc.header+"\n 1  10.0.0.1  1.0 ms\n")
		if tr.Dest != tc.want {
			t.Errorf("%q -> dest %q, want %q", tc.header, tr.Dest, tc.want)
		}
	}
}

func TestParseCRLFAndBlankLines(t *testing.T) {
	text := "\r\n\r\ntraceroute to 203.0.113.20 (203.0.113.20), 30 hops max\r\n\r\n 1  10.0.0.1  1.000 ms\r\n 2  203.0.113.20  2.000 ms\r\n"
	tr := mustParse(t, text)
	if len(tr.Hops) != 2 || tr.Hops[1].Number != 2 {
		t.Fatalf("hops = %+v", tr.Hops)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
		line int
	}{
		{"hop before header", " 1  10.0.0.1  1.0 ms\n", "expected a 'traceroute to ...' header before the hops", 1},
		{"malformed header", "traceroute example.org (203.0.113.20)\n 1  10.0.0.1  1.0 ms\n", "malformed traceroute header", 1},
		{"header without address", "traceroute to example.org, 30 hops max\n 1  10.0.0.1  1.0 ms\n", "cannot determine destination address from header", 1},
		{"second header", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1  1.0 ms\ntraceroute to 203.0.113.21 (203.0.113.21), 30 hops max\n", "unexpected second traceroute header", 3},
		{"continuation line", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1  1.0 ms\n    0.8 ms  0.9 ms\n", "hop number must be a positive integer, got \"0.8\"", 3},
		{"letter start", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n hop two\n", "expected a hop number at the start of the line", 2},
		{"hop zero", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n0  10.0.0.1  1.0 ms\n", "hop number must be a positive integer", 2},
		{"repeated hop", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1  1.0 ms\n 1  10.0.0.2  1.0 ms\n", "hop numbers must increase (got 1 after 1)", 3},
		{"decreasing hop", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 2  10.0.0.1  1.0 ms\n 1  10.0.0.2  1.0 ms\n", "hop numbers must increase (got 1 after 2)", 3},
		{"no probe results", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1\n", "hop 1 has no probe results", 2},
		{"hostname only hop", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  gw.example.net\n", "hop 1 has no probe results", 2},
		{"numbers without ms", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1  1.0 2.0\n", "hop 1 has no probe results", 2},
		{"mtr style line", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1.|-- 10.0.0.1  0.0%  3  0.5 0.5 0.5 0.5 0.0\n", "hop number must be a positive integer", 2},
		{"error after blank lines", "\n\ntraceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  10.0.0.1  1.0 ms\n 1  10.0.0.2  1.0 ms\n", "hop numbers must increase", 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.text)
			if err == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *ParseError, got %T", err)
			}
			if pe.Line != tc.line {
				t.Errorf("error line = %d, want %d (%v)", pe.Line, tc.line, err)
			}
			if !strings.HasPrefix(err.Error(), "line ") {
				t.Errorf("error %q should start with the line number", err.Error())
			}
		})
	}
}

func TestParseDocumentLevelErrors(t *testing.T) {
	for _, text := range []string{"", "\n\n", "   \n\t\n"} {
		_, err := Parse(text)
		if err == nil || !strings.Contains(err.Error(), "no traceroute header found (expected 'traceroute to <host> (<ip>), ...')") {
			t.Errorf("Parse(%q) error = %v", text, err)
		}
		var pe *ParseError
		if errors.As(err, &pe) {
			t.Errorf("document-level error should not carry a line number: %v", err)
		}
	}
	_, err := Parse("traceroute to 203.0.113.20 (203.0.113.20), 30 hops max, 60 byte packets\n\n")
	if err == nil || !strings.Contains(err.Error(), "trace has no hops") {
		t.Errorf("header-only trace error = %v", err)
	}
}

func TestParseErrorMessageFormat(t *testing.T) {
	pe := &ParseError{Line: 7, Msg: "something"}
	if pe.Error() != "line 7: something" {
		t.Errorf("Error() = %q", pe.Error())
	}
	pe = &ParseError{Msg: "no line"}
	if pe.Error() != "no line" {
		t.Errorf("Error() = %q", pe.Error())
	}
}
