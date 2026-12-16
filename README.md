# netpath

**Traceroute path analyser.** Save the output of `traceroute -n` (or `traceroute6 -n`) and run it through netpath. It points at the things that are easy to miss when skimming a wall of hops: a router you've already seen (routing loop), a run of silent hops, a private or CGNAT address showing up *after* a public hop, a sudden latency step, and — given the return path — a forward/reverse pair that shares nothing. Single static Go binary, no dependencies, no network calls.

![netpath demo output](docs/screenshot.png)

```
 netpath 1.0.0  traceroute path analyser                                                path analysis
 ────────────────────────────────────────────────────────────────────────────────────────────────────
 trace       fixtures/forward.txt · 203.0.113.20 · 8 hops · reached
 reverse     fixtures/reverse.txt · 5 hops · 0 shared with forward
 rules       loops · silent runs ≥3 hops · private leaks · latency jumps >100 ms · asymmetry
 result      1 critical · 4 warnings
 ────────────────────────────────────────────────────────────────────────────────────────────────────
   FINDINGS                                                               1 critical · 4 warnings
   CRIT  NP002 hop 7      routing loop: 198.51.100.9 appears at hops 2 and 7
   WARN  NP003 hop 3      3 silent hops in a row (hops 3–5) — probes got no reply
   WARN  NP004 hop 6      private address 10.20.30.1 at hop 6 after a public hop — internal
                           routing leaked into the path
   WARN  NP005 hop 8      latency jumps +110.5 ms at hop 8 (8.4 ms → 118.9 ms)
   WARN  NP006 path       asymmetric route: forward and reverse share no intermediate hops
 ────────────────────────────────────────────────────────────────────────────────────────────────────
 verdict     1 critical · 4 warnings — fix the routing loop before the next change window · exit 2
```

## Quick start

```bash
go build -o netpath .                         # single binary, stdlib only
./netpath demo                                # analyse the bundled forward + reverse pair
traceroute -n 203.0.113.20 > forward.txt
netpath check forward.txt
# from the other side of the path (or a looking glass):
traceroute -n 10.10.11.103 > reverse.txt
netpath check forward.txt --reverse reverse.txt
netpath check forward.txt --json              # machine-readable
go test ./...                                 # unit + CLI tests
```

Go 1.22+. `go run . demo` works too.

## Checks

| ID    | Severity | Rule |
|-------|----------|------|
| NP001 | CRIT     | **Destination never reached**: the destination address does not answer on any hop (an ICMP error marker such as `!H`/`!N` is named with its hop, otherwise the last responding hop is reported, or `path` if nothing answered). |
| NP002 | CRIT     | **Routing loop**: an address appears on more than one hop (reported against the hop where it reappears, e.g. `appears at hops 2 and 7`). Several repeats in one hop are not a loop. |
| NP003 | WARN     | **Three or more consecutive silent hops** (only `*` timeouts, no RTT, no marker). Partial replies and marker hops break the run. |
| NP004 | WARN     | A **private or CGNAT address after a public hop** — the path goes public and then drops back into internal space. Private prefixes before any public hop are normal. |
| NP005 | WARN     | **Latency jump**: the fastest probe of a responding hop is more than 100 ms slower than the previous responding hop. Silent hops are skipped; drops are ignored. |
| NP006 | WARN     | **Asymmetry** (only with `--reverse`): the forward and reverse traces share no intermediate hop. Destination addresses on either side are not counted as shared. Skipped when either trace has no intermediate hops at all. |

Findings are sorted critical-first, then by hop number, with `path`-level findings last. Exit codes: `0` clean, `1` warnings only, `2` at least one critical finding or bad input.

Address classification used by NP004:

- **private** — `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, IPv6 `fc00::/7`, `fe80::/10`
- **cgnat** — `100.64.0.0/10`
- **loopback** — `127.0.0.0/8`, `::1` (ignored by NP004: neither public nor a leak)
- **public** — everything else

## Input format

Any plain `traceroute -n` or `traceroute6 -n` capture works:

```
traceroute to 203.0.113.20 (203.0.113.20), 30 hops max, 60 byte packets
 1  10.10.11.1  0.512 ms  0.488 ms  0.501 ms
 2  198.51.100.9  4.212 ms  4.188 ms  4.221 ms
 3  * * *
 4  10.20.30.1 (10.20.30.1)  5.104 ms !H  5.077 ms
```

- Header: `traceroute` / `traceroute6` `to <host> (<ip>), ...`. The destination address is taken from the parentheses, or from the host itself when it is already an IP. A header without an address (e.g. `traceroute to example.org, 30 hops max`) is rejected — capture with `-n`, or keep the default parenthesised output.
- Hop lines start with a strictly increasing hop number. Tokens understood: bare IPs, `gw.name (ip)` pairs, comma-terminated addresses, `<number> ms` RTTs, `*` timeouts, `!H`/`!N`/`!X`-style markers and `MPLS:` label stacks (ignored).
- Blank lines and CRLF line endings are fine. Continuation lines (wrapped RTTs) and mtr-style rows are rejected with a line number rather than misread.
- Malformed input aborts with the file and line: `netpath: trace.txt: line 3: hop numbers must increase (got 1 after 1)`.

## Usage

```
netpath check FILE [--reverse FILE] [--json] [--color|--no-color]
netpath demo       [--json] [--color|--no-color]
netpath version
netpath help
```

Colours are on only when stdout is a terminal; `--color` forces them, `--no-color` or a non-empty `NO_COLOR` turns them off, `FORCE_COLOR=1` turns them on. `--json` never contains escape codes.

JSON output:

```json
{
  "tool": "netpath",
  "version": "1.0.0",
  "trace": "fixtures/forward.txt",
  "destination": "203.0.113.20",
  "hops": 8,
  "reverse": "fixtures/reverse.txt",
  "shared_hops": 0,
  "summary": { "critical": 1, "warnings": 4 },
  "findings": [
    { "id": "NP002", "severity": "CRIT", "ref": "hop 7",
      "title": "routing loop: 198.51.100.9 appears at hops 2 and 7" }
  ],
  "exit_code": 2
}
```

`reverse` and `shared_hops` are omitted when `--reverse` is not given.

### In a script

```bash
traceroute -n "$target" > "/var/tmp/path-$target.txt" || true
netpath check "/var/tmp/path-$target.txt" --no-color || echo "path looks suspicious"   # 1 = warnings, 2 = critical
```

## Project layout

```
main.go                        CLI, colour handling, embedded demo traces
parse.go                       traceroute capture parser and validation
analyze.go                     NP001–NP006 rules, address classification, Report type
report.go                      terminal layout and JSON output
fixtures/forward.txt           demo forward trace (8 hops, deliberate problems)
fixtures/reverse.txt           demo reverse trace (5 hops, shares no hop with forward)
*_test.go                      parser, rule, layout and CLI tests
docs/screenshot.png            demo run
```

## Tests

```bash
go test ./...
```

39 tests cover header/destination forms, IPv4 and IPv6 hops, name and MPLS tokens, mid-hop route changes, CRLF input, 14 kinds of malformed input with their line numbers, every rule and its boundary (two vs three silent hops, 100.0 vs 100.1 ms jumps, private prefixes before public hops, CGNAT ranges, `!H` markers, destination appearing in the reverse trace), finding order, exit codes, the exact rendered layout within 101 columns, JSON shape with and without `--reverse`, and CLI errors and colour precedence.

## License

MIT
