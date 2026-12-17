import json
from pathlib import Path
from typing import Any

from iptables_audit import __version__
from iptables_audit.cli import main, render_text

SAMPLE = "\n".join(
    [
        "*filter",
        ":INPUT ACCEPT [0:0]",
        "-A INPUT -p tcp --dport 22 -j ACCEPT",
        "-A INPUT -j ACCEPT",
        "COMMIT",
        "bad",
    ]
)


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "rules.v4"
    conf.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(conf), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["rules"] == 2
    assert payload["summary"]["policies"] == 1
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 2

    assert main([str(conf), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert len(high["findings"]) == 2
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "rules.v4"
    conf.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(conf)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 2 rule(s), 1 policy(ies), 1 malformed line(s)." in text
    assert "Findings (4):" in text
    assert "[HIGH] default_accept_policy" in text
    assert "examples=line 2: :INPUT ACCEPT" in text

    assert main([str(conf), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.v4"
    clean.write_text(
        "*filter\n:INPUT DROP [0:0]\n-A INPUT -j LOG\n-A INPUT -j DROP\nCOMMIT\n",
        encoding="utf-8",
    )
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky iptables settings found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.v4"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.v4")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "rules": 0,
            "policies": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No risky iptables settings found." in render_text(result)
