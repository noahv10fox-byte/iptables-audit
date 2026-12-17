"""Heuristic checks for iptables-save rules."""

from __future__ import annotations

from typing import Any

from iptables_audit.parser import Policy, Rule

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SENSITIVE_PORTS = {
    "22": "ssh",
    "23": "telnet",
    "445": "smb",
    "1433": "mssql",
    "3306": "mysql",
    "3389": "rdp",
    "5432": "postgres",
    "6379": "redis",
    "27017": "mongodb",
}
RESTRICTED_SOURCES = {"0.0.0.0/0", "::/0"}
OPEN_NETWORKS = {"all", "any"}
SELECTOR_FLAGS = {
    "-p",
    "--protocol",
    "-s",
    "--source",
    "-d",
    "--destination",
    "-i",
    "--in-interface",
    "-o",
    "--out-interface",
    "--dport",
    "--dports",
    "--sport",
    "--sports",
    "--state",
    "--ctstate",
    "-m",
    "--match",
}


def option_values(tokens: tuple[str, ...], flag: str) -> list[str]:
    """Return values that follow a flag in a token list."""

    values: list[str] = []
    for index, token in enumerate(tokens[:-1]):
        if token == flag:
            values.append(tokens[index + 1])
    return values


def option_value(tokens: tuple[str, ...], flag: str) -> str | None:
    """Return the first value for a flag, or None."""

    values = option_values(tokens, flag)
    return values[0] if values else None


def target(tokens: tuple[str, ...]) -> str:
    """Return the jump target in upper case, or an empty string."""

    return (option_value(tokens, "-j") or "").upper()


def _ports(tokens: tuple[str, ...]) -> list[str]:
    values: list[str] = []
    for flag in ("--dport", "--dports"):
        for raw in option_values(tokens, flag):
            values.extend(part.strip() for part in raw.split(",") if part.strip())
    return values


def _source_restricted(tokens: tuple[str, ...]) -> bool:
    source = option_value(tokens, "-s") or option_value(tokens, "--source")
    return source is None or source in RESTRICTED_SOURCES


def analyze(
    rules: list[Rule],
    policies: list[Policy],
    min_severity: str = "low",
) -> dict[str, Any]:
    """Analyze firewall policies and rules."""

    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}

    def hit(rule: str, example: str) -> None:
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            bucket.append(example)

    filter_policies = [item for item in policies if item.table == "filter"]
    filter_rules = [item for item in rules if item.table == "filter"]

    for policy in filter_policies:
        if policy.chain in {"INPUT", "FORWARD"} and policy.policy == "ACCEPT":
            hit("default_accept_policy", f"line {policy.line}: :{policy.chain} {policy.policy}")

    for rule in filter_rules:
        rendered = f"line {rule.line}: -A {rule.chain} {' '.join(rule.tokens)}"
        target_name = target(rule.tokens)
        rule_ports = _ports(rule.tokens)
        if rule.chain in {"INPUT", "FORWARD"} and target_name == "ACCEPT":
            sensitive = [port for port in rule_ports if port in SENSITIVE_PORTS]
            if sensitive and _source_restricted(rule.tokens):
                names = ",".join(f"{port}/{SENSITIVE_PORTS[port]}" for port in sensitive)
                hit("exposed_service_port", f"{rendered} ({names})")
            flags = {token for token in rule.tokens if token in SELECTOR_FLAGS}
            if not flags:
                hit("accept_all_rule", rendered)
        protocol = (option_value(rule.tokens, "-p") or "").lower()
        if (
            rule.chain == "INPUT"
            and target_name == "ACCEPT"
            and protocol in {"icmp", "icmpv6", "1", "58", "all", "any"}
            and _source_restricted(rule.tokens)
        ):
            hit("icmp_accept_any", rendered)

    input_log = any(rule.chain == "INPUT" and target(rule.tokens) == "LOG" for rule in filter_rules)
    if filter_rules and not input_log:
        hit("no_log_rule", f"lines: {len(filter_rules)} filter rule(s) without INPUT LOG target")

    meta = {
        "default_accept_policy": ("high", "filter INPUT or FORWARD policy is ACCEPT"),
        "exposed_service_port": ("high", "sensitive service port is accepted from any source"),
        "accept_all_rule": ("medium", "rule accepts all traffic with no match criteria"),
        "icmp_accept_any": ("medium", "ICMP is accepted from any source"),
        "no_log_rule": ("low", "INPUT chain has no LOG jump"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule_name, count in counts.items():
        severity, message = meta[rule_name]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule_name,
                "severity": severity,
                "count": count,
                "examples": examples[rule_name],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_rule[finding["rule"]] = finding["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "rules": len(rules),
            "policies": len(policies),
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
