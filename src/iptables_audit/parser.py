"""Parse iptables-save output."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Policy:
    """A built-in chain policy line."""

    table: str
    chain: str
    policy: str
    line: int


@dataclass(frozen=True)
class Rule:
    """One firewall rule."""

    table: str
    chain: str
    line: int
    tokens: tuple[str, ...]


@dataclass
class ParsedIptables:
    """Policies, rules and malformed lines."""

    policies: list[Policy] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def parse_text(text: str, source: str = "<stdin>") -> ParsedIptables:
    """Parse iptables-save text into policies and rules."""

    parsed = ParsedIptables()
    table = ""
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            table = line[1:].strip().lower()
            if not table:
                parsed.malformed_lines.append((source, number, line[:200]))
            continue
        if line == "COMMIT":
            table = ""
            continue
        if not table:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            if len(parts) < 2:
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            parsed.policies.append(
                Policy(table=table, chain=parts[0].upper(), policy=parts[1].upper(), line=number)
            )
            continue
        if line.startswith("-A "):
            parts = line.split()
            if len(parts) < 3:
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            parsed.rules.append(
                Rule(
                    table=table,
                    chain=parts[1].upper(),
                    line=number,
                    tokens=tuple(parts[2:]),
                )
            )
            continue
        if line.startswith("-N "):
            continue
        parsed.malformed_lines.append((source, number, line[:200]))
    return parsed


def merge(parsed: ParsedIptables, other: ParsedIptables) -> None:
    """Append policies, rules and malformed lines from another parsed file."""

    parsed.policies.extend(other.policies)
    parsed.rules.extend(other.rules)
    parsed.malformed_lines.extend(other.malformed_lines)
