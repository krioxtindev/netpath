package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exec(args ...string) (int, string, string) {
	var out, err bytes.Buffer
	code := run(args, &out, &err)
	return code, out.String(), err.String()
}

func TestVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}} {
		code, out, err := exec(args...)
		if code != 0 || out != "netpath "+version+"\n" || err != "" {
			t.Errorf("%v -> code %d out %q err %q", args, code, out, err)
		}
	}
	for _, args := range [][]string{{}, {"help"}, {"--help"}, {"-h"}} {
		code, out, err := exec(args...)
		if code != 0 || err != "" {
			t.Errorf("%v -> code %d err %q", args, code, err)
		}
		for _, want := range []string{"usage:", "netpath check FILE [--reverse FILE]", "NP006", "Exit codes: 0 no findings"} {
			if !strings.Contains(out, want) {
				t.Errorf("help output missing %q", want)
			}
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"frobnicate"}, `unknown command "frobnicate"`},
		{[]string{"check"}, "check needs a trace file"},
		{[]string{"check", "trace.txt", "--bogus"}, "unknown flag --bogus"},
		{[]string{"check", "a.txt", "b.txt"}, "expected one trace file"},
		{[]string{"check", "a.txt", "--reverse"}, "flag --reverse needs a value"},
		{[]string{"demo", "extra"}, "demo takes no positional arguments"},
		{[]string{"demo", "--nope"}, "unknown flag --nope"},
		{[]string{"demo", "--reverse", "rev.txt"}, "--reverse is only valid with check"},
		{[]string{"version", "--json"}, "netpath version"},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			code, out, err := exec(tc.args...)
			if tc.args[0] == "version" {
				// version ignores trailing flags; just make sure it is not an error path
				if code != 0 {
					t.Fatalf("version returned %d", code)
				}
				return
			}
			if code != 2 || out != "" {
				t.Fatalf("code %d out %q, want 2 and empty stdout", code, out)
			}
			if !strings.Contains(err, "netpath: ") || !strings.Contains(err, tc.want) {
				t.Errorf("stderr = %q, want %q", err, tc.want)
			}
		})
	}
}

func TestDemoPlainAndJSON(t *testing.T) {
	code, out, err := exec("demo", "--no-color")
	want := Render(demoReport(t), false)
	if code != 2 || err != "" || out != want {
		t.Fatalf("demo plain: code %d err %q; output matches render: %v", code, err, out == want)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("--no-color output contains escapes")
	}

	code, out, err = exec("demo", "--json")
	if code != 2 || err != "" {
		t.Fatalf("demo json: code %d err %q", code, err)
	}
	if out != AsJSON(demoReport(t)) {
		t.Errorf("demo --json does not match AsJSON")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got["trace"] != "fixtures/forward.txt" || got["exit_code"].(float64) != 2 {
		t.Errorf("unexpected JSON header: %v %v", got["trace"], got["exit_code"])
	}
}

func TestCheckFileExitCodes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	clean := write("clean.txt", cleanTrace)
	code, out, err := exec("check", clean, "--no-color")
	if code != 0 || err != "" {
		t.Fatalf("clean trace: code %d err %q", code, err)
	}
	if !strings.Contains(out, "· exit 0") || !strings.HasPrefix(out, " netpath "+version) || !strings.Contains(out, "· 3 hops · reached") {
		t.Errorf("clean output: %q", out)
	}
	code, out, _ = exec("check", clean, "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 {
		t.Fatalf("clean json: code %d err %v", code, err)
	}
	if got["trace"] != clean || got["exit_code"].(float64) != 0 {
		t.Errorf("clean json header: %v", got)
	}

	warn := write("warn.txt", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  * * *\n 3  * * *\n 4  * * *\n 5  203.0.113.20  2.0 ms\n")
	code, out, err = exec("check", warn, "--json")
	if code != 1 || err != "" {
		t.Fatalf("warn trace: code %d err %q", code, err)
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["summary"].(map[string]any)["warnings"].(float64) != 1 || got["exit_code"].(float64) != 1 {
		t.Errorf("warn json: %v", got["summary"])
	}
	if _, present := got["reverse"]; present {
		t.Errorf("reverse should be omitted without --reverse")
	}

	crit := write("crit.txt", "traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  198.51.100.8 !H\n")
	code, out, err = exec("check", crit, "--no-color")
	if code != 2 || err != "" {
		t.Fatalf("crit trace: code %d err %q", code, err)
	}
	if !strings.Contains(out, "NP001") || !strings.Contains(out, "· exit 2") || !strings.Contains(out, "· not reached") {
		t.Errorf("crit output: %q", out)
	}
}

func TestCheckWithReverse(t *testing.T) {
	dir := t.TempDir()
	fwd := filepath.Join(dir, "fwd.txt")
	rev := filepath.Join(dir, "rev.txt")
	os.WriteFile(fwd, []byte("traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  203.0.113.20  2.0 ms\n"), 0o644)
	os.WriteFile(rev, []byte("traceroute to 10.10.11.103 (10.10.11.103), 30 hops max\n 1  192.0.2.99  1.0 ms\n 2  10.10.11.103  2.0 ms\n"), 0o644)

	code, out, err := exec("check", fwd, "--reverse", rev, "--no-color")
	if code != 1 || err != "" {
		t.Fatalf("reverse asymmetry: code %d err %q", code, err)
	}
	if !strings.Contains(out, "reverse     "+rev+" · 2 hops · 0 shared with forward") || !strings.Contains(out, "NP006") {
		t.Errorf("reverse output: %q", out)
	}

	code, out, err = exec("check", "--reverse", rev, fwd, "--json")
	if code != 1 || err != "" {
		t.Fatalf("flags before file: code %d err %q", code, err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["trace"] != fwd || got["reverse"] != rev || got["shared_hops"].(float64) != 0 {
		t.Errorf("json with reverse: %v", got)
	}

	// Shared hop: clean exit.
	os.WriteFile(rev, []byte("traceroute to 10.10.11.103 (10.10.11.103), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  10.10.11.103  2.0 ms\n"), 0o644)
	code, _, err = exec("check", fwd, "--reverse", rev, "--json")
	if code != 0 || err != "" {
		t.Errorf("symmetric check: code %d err %q", code, err)
	}
}

func TestCheckFileErrors(t *testing.T) {
	dir := t.TempDir()

	code, out, err := exec("check", filepath.Join(dir, "missing.txt"))
	if code != 2 || out != "" || !strings.Contains(err, "netpath: cannot read") || !strings.Contains(err, "no such file or directory") {
		t.Errorf("missing file: code %d out %q err %q", code, out, err)
	}

	bad := filepath.Join(dir, "bad.txt")
	os.WriteFile(bad, []byte("traceroute to 203.0.113.20 (203.0.113.20), 30 hops max\n 1  198.51.100.9  1.0 ms\n 2  198.51.100.10\n"), 0o644)
	code, out, err = exec("check", bad)
	if code != 2 || out != "" {
		t.Fatalf("bad trace: code %d out %q", code, out)
	}
	if want := "netpath: " + bad + ": line 3: hop 2 has no probe results"; !strings.Contains(err, want) {
		t.Errorf("stderr = %q, want substring %q", err, want)
	}

	empty := filepath.Join(dir, "empty.txt")
	os.WriteFile(empty, []byte("; nothing here\n"), 0o644)
	code, out, err = exec("check", empty)
	if code != 2 || out != "" || !strings.Contains(err, "netpath: "+empty+": line 1: expected a 'traceroute to ...' header before the hops") {
		t.Errorf("empty trace: code %d out %q err %q", code, out, err)
	}

	fwd := filepath.Join(dir, "fwd.txt")
	os.WriteFile(fwd, []byte(cleanTrace), 0o644)
	code, out, err = exec("check", fwd, "--reverse", filepath.Join(dir, "nope.txt"))
	if code != 2 || out != "" || !strings.Contains(err, "netpath: cannot read") || !strings.Contains(err, "nope.txt") {
		t.Errorf("missing reverse file: code %d out %q err %q", code, out, err)
	}

	badRev := filepath.Join(dir, "badrev.txt")
	os.WriteFile(badRev, []byte("1  10.0.0.1  1.0 ms\n"), 0o644)
	code, out, err = exec("check", fwd, "--reverse", badRev)
	if code != 2 || out != "" {
		t.Fatalf("bad reverse: code %d out %q", code, out)
	}
	if want := "netpath: " + badRev + ": line 1: expected a 'traceroute to ...' header before the hops"; !strings.Contains(err, want) {
		t.Errorf("reverse parse error = %q, want substring %q", err, want)
	}
}

func TestColourPrecedence(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("FORCE_COLOR", "")
	code, out, _ := exec("demo", "--color")
	if code != 2 || !strings.Contains(out, "\x1b[") {
		t.Errorf("--color should force ANSI output")
	}
	if stripANSI(out) != Render(demoReport(t), false) {
		t.Errorf("stripped colour output differs from plain render")
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("FORCE_COLOR", "1")
	_, out, _ = exec("demo", "--no-color")
	if strings.Contains(out, "\x1b[") {
		t.Errorf("--no-color should suppress ANSI output")
	}

	_, out, _ = exec("demo")
	if !strings.Contains(out, "\x1b[") {
		t.Errorf("FORCE_COLOR should enable ANSI output")
	}

	t.Setenv("NO_COLOR", "1")
	_, out, _ = exec("demo")
	if strings.Contains(out, "\x1b[") {
		t.Errorf("NO_COLOR should disable ANSI output")
	}

	t.Setenv("NO_COLOR", "")
	_, out, _ = exec("demo", "--json", "--color")
	if strings.Contains(out, "\x1b[") {
		t.Errorf("JSON output must not contain escape codes")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Errorf("JSON with --color invalid: %v", err)
	}

	t.Setenv("FORCE_COLOR", "")
	_, outA, _ := exec("demo", "--no-color", "--json")
	_, outB, _ := exec("demo", "--json", "--no-color")
	if outA != outB {
		t.Errorf("flag order changed output")
	}
}
