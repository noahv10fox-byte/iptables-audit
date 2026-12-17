# iptables-audit

`iptables-audit` is an offline Python CLI that audits `iptables-save` output. It
highlights ACCEPT default policies, sensitive service ports open to any source,
rules that accept all traffic, unrestricted ICMP acceptance, and INPUT chains
without logging. Version **0.1.0**.

It reads local files only. It does not change rules, run `iptables`, or load
kernel modules.

## Input format

Files use `iptables-save` text format:

- `*table` starts a table.
- `:CHAIN POLICY [counters]` declares a chain policy.
- `-A CHAIN [matches] -j TARGET` defines a rule.
- `-N CHAIN` declares a user chain and is ignored.
- `COMMIT` ends the current table.
- Blank lines and lines starting with `#` are ignored.

Rules outside a table, policy lines with missing fields, rule lines without a
chain, and other non-comment lines are counted as malformed.

## Checks

- **high – `default_accept_policy`:** a `filter` table `INPUT` or `FORWARD`
  chain has policy `ACCEPT`.
- **high – `exposed_service_port`:** a `filter` table `INPUT` or `FORWARD` rule
  jumps to `ACCEPT`, matches one of these destination ports with `--dport` or
  `--dports`, and has no source restriction (or source `0.0.0.0/0` / `::/0`):
  `22`, `23`, `445`, `1433`, `3306`, `3389`, `5432`, `6379`, `27017`.
- **medium – `accept_all_rule`:** a `filter` table `INPUT` or `FORWARD` rule
  jumps to `ACCEPT` with no match selectors such as protocol, source,
  interface, port, state, or module.
- **medium – `icmp_accept_any`:** a `filter` `INPUT` rule accepts ICMP or ICMPv6
  (or all protocols) with no source restriction.
- **low – `no_log_rule`:** `filter` rules exist but no `INPUT` rule jumps to
  `LOG`.

Findings are grouped per rule. Each finding has a count and up to three
examples with line numbers.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
iptables-audit rules.v4
iptables-audit rules.v4 --json
iptables-audit rules.v4 --min-severity high
iptables-audit rules.v4 --fail-on-findings
python -m iptables_audit rules.v4
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `rules.v4` had a `filter` table with `INPUT` policy `ACCEPT`, `FORWARD`
policy `DROP`, and three rules: accept TCP port 22, accept ICMP, and accept
everything. No rule jumps to `LOG`.

Command:

```bash
iptables-audit rules.v4
```

Real output:

```text
Scanned 1 file(s): 3 rule(s), 2 policy(ies), 0 malformed line(s).
Findings (5):
  [HIGH] default_accept_policy (1): filter INPUT or FORWARD policy is ACCEPT examples=line 2: :INPUT ACCEPT
  [HIGH] exposed_service_port (1): sensitive service port is accepted from any source examples=line 4: -A INPUT -p tcp --dport 22 -j ACCEPT (22/ssh)
  [MEDIUM] accept_all_rule (1): rule accepts all traffic with no match criteria examples=line 6: -A INPUT -j ACCEPT
  [MEDIUM] icmp_accept_any (1): ICMP is accepted from any source examples=line 5: -A INPUT -p icmp -j ACCEPT
  [LOW] no_log_rule (1): INPUT chain has no LOG jump examples=lines: 3 filter rule(s) without INPUT LOG target
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=iptables_audit --cov-branch --cov-fail-under=85
```

These checks run on Python 3.10, 3.11, and 3.12. A `v*` tag runs the release
workflow, checks the tag against `pyproject.toml`, builds the wheel and source
distribution, and uploads both to a GitHub release.

## Honest limits

- Only the `filter` table is analyzed. `nat`, `mangle`, `raw`, and `security`
  rules are parsed but not checked.
- The parser does not expand variables, resolve `--wait` or `-w`, handle line
  continuations, or model `iptables-restore` counters. Rules with negated
  matches (`! -s`) or multiport ranges are treated as plain tokens and are not
  normalized.
- Source restrictions are recognized only with `-s` or `--source`. Interface
  restrictions, `-m conntrack --ctorigdstport`, `ipset` matches, and custom
  chains are not followed, so a rule that accepts traffic and delegates to
  another chain is not traced end to end.
- Service names in `--dport` (such as `ssh`) are not resolved to port numbers.
  Port ranges such as `8000:9000` are not expanded.
- The analyzer does not detect conflicting rules, shadowed rules, rules after a
  terminal DROP, or policy ordering problems. It does not validate that the
  rule syntax is accepted by your iptables version.
- `no_log_rule` only checks for a `LOG` jump in `INPUT`. Rate-limited logging,
  NFLOG targets, and logging in user chains are not considered.
- There is no baseline, diff mode, allowlist, or exception mechanism.
