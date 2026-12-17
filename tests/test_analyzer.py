from typing import Any

from iptables_audit.analyzer import analyze, option_value, option_values, target
from iptables_audit.parser import parse_text


def run(text: str, min_severity: str = "low") -> dict[str, Any]:
    parsed = parse_text(text, source="rules.v4")
    return analyze(parsed.rules, parsed.policies, min_severity=min_severity)


def test_detects_all_risky_rules() -> None:
    text = "\n".join(
        [
            "*filter",
            ":INPUT ACCEPT [0:0]",
            ":FORWARD ACCEPT [0:0]",
            "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
            "-A INPUT -p tcp --dports 443,445,8443 -j ACCEPT",
            "-A FORWARD -p tcp --dport 3306 -s 10.0.0.0/8 -j ACCEPT",
            "-A INPUT -p tcp --dport 22 -s 192.0.2.10 -j ACCEPT",
            "-A INPUT -p icmp -j ACCEPT",
            "-A INPUT -j ACCEPT",
            "-A INPUT -i lo -j ACCEPT",
            "-A INPUT -p tcp --dport 443 -j DROP",
            "COMMIT",
        ]
    )
    result = run(text)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["default_accept_policy"]["count"] == 2
    assert rules["default_accept_policy"]["severity"] == "high"
    assert rules["exposed_service_port"]["count"] == 2
    assert rules["exposed_service_port"]["severity"] == "high"
    assert "22/ssh" in rules["exposed_service_port"]["examples"][0]
    assert "445/smb" in rules["exposed_service_port"]["examples"][1]
    assert rules["accept_all_rule"]["count"] == 1
    assert rules["icmp_accept_any"]["count"] == 1
    assert rules["no_log_rule"]["severity"] == "low"
    assert result["summary"]["rules"] == 8
    assert result["summary"]["policies"] == 2
    assert result["findings"][0]["severity"] == "high"


def test_clean_firewall_with_logging_and_severity_filter() -> None:
    text = "\n".join(
        [
            "*filter",
            ":INPUT DROP [0:0]",
            ":FORWARD DROP [0:0]",
            "-A INPUT -i lo -j ACCEPT",
            "-A INPUT -p tcp --dport 22 -s 192.0.2.10 -j ACCEPT",
            "-A INPUT -p tcp --dport 443 -j ACCEPT",
            "-A INPUT -j LOG --log-prefix DROP:",
            "-A INPUT -j DROP",
            "COMMIT",
        ]
    )
    result = run(text)
    assert result["findings"] == []
    assert result["summary"]["by_severity"] == {"high": 0, "medium": 0, "low": 0}

    risky = "\n".join(
        [
            "*filter",
            ":INPUT ACCEPT [0:0]",
            "-A INPUT -p icmp -j ACCEPT",
            "-A INPUT -j LOG",
        ]
    )
    only_high = run(risky, "high")
    assert [item["rule"] for item in only_high["findings"]] == ["default_accept_policy"]
    medium = run(risky, "medium")
    assert [item["rule"] for item in medium["findings"]] == [
        "default_accept_policy",
        "icmp_accept_any",
    ]
    low = run(risky)
    assert len(low["findings"]) == 2


def test_other_tables_non_accept_rules_and_helpers() -> None:
    text = "\n".join(
        [
            "*nat",
            ":PREROUTING ACCEPT [0:0]",
            "-A PREROUTING -j ACCEPT",
            "COMMIT",
            "*filter",
            "-A INPUT -p tcp --dport 22 -j DROP",
            "-A INPUT -p icmp -s 10.0.0.0/8 -j ACCEPT",
            "-A INPUT -p tcp --dport 3306 -s 0.0.0.0/0 -j ACCEPT",
        ]
    )
    result = run(text)
    rules = {item["rule"] for item in result["findings"]}
    assert rules == {"no_log_rule", "exposed_service_port"}

    tokens = ("-p", "tcp", "--dport", "22", "--dport", "80", "-j", "ACCEPT")
    assert option_values(tokens, "--dport") == ["22", "80"]
    assert option_value(tokens, "-j") == "ACCEPT"
    assert option_value(tokens, "--sport") is None
    assert target(tokens) == "ACCEPT"
    assert run("*filter\nCOMMIT\n")["findings"] == []
    assert analyze([], [])["findings"] == []
    assert run("*filter\n-A INPUT -j ACCEPT\n", "unknown")["findings"][0]["rule"] == (
        "accept_all_rule"
    )
