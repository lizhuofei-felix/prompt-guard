"""SARIF 2.1.0 serialization for prompt-guard scan findings."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from .scan import Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPO_URL = "https://github.com/lzffelix/prompt-guard"

SEVERITY_TO_LEVEL: dict[str, str] = {
    "high": "error",
    "medium": "warning",
    "suspect": "note",
    "low": "note",
}

SEVERITY_TO_SCORE: dict[str, str] = {
    "high": "8.0",
    "medium": "5.0",
    "suspect": "3.0",
    "low": "3.0",
}

_LEVEL_RANK: dict[str, int] = {
    "note": 1,
    "warning": 2,
    "error": 3,
}

_LINE_SUFFIX_RE = re.compile(r":line\s+(\d+)\s*$")


def _tool_version() -> str:
    try:
        return version("prompt-guard-scanner")
    except PackageNotFoundError:
        return "0.4.2"


def _artifact_uri(file_path: str, base_dir: Path) -> str:
    """Return a workspace-relative URI when inside base_dir, else a relative or basename URI."""
    path = Path(file_path)
    try:
        resolved = path.resolve()
        base_resolved = base_dir.resolve()
    except OSError:
        return quote(path.name if path.is_absolute() else path.as_posix(), safe="/")
    try:
        rel = resolved.relative_to(base_resolved)
        return quote(rel.as_posix(), safe="/")
    except ValueError:
        if not path.is_absolute():
            return quote(path.as_posix(), safe="/")
        return quote(path.name, safe="/")


def _parse_start_line(location: str) -> int | None:
    match = _LINE_SUFFIX_RE.search(location)
    if not match:
        return None
    line_no = int(match.group(1))
    return line_no if line_no >= 1 else None


def _rule_name(rule_id: str) -> str:
    return "".join(part.capitalize() for part in rule_id.split("_") if part) or "PromptGuardFinding"


def _rule_description(rule_id: str) -> str:
    if rule_id == "scan_error":
        return "File could not be scanned completely and is treated as a high-severity finding."
    return f"Prompt-guard detection in channel '{rule_id}'."


def severity_to_sarif_level(severity: str) -> str:
    """Map a prompt-guard severity string to a SARIF 2.1.0 result level."""
    return SEVERITY_TO_LEVEL.get(severity.lower(), "note")


def severity_to_security_severity(severity: str) -> str:
    """Map a prompt-guard severity string to a GitHub Code Scanning security-severity score."""
    return SEVERITY_TO_SCORE.get(severity.lower(), "3.0")


def build_sarif(
    findings: list[Finding],
    unscannable: list[dict[str, str]] | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log dictionary from findings and unscannable file records."""
    root = base_dir if base_dir is not None else Path.cwd()
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    def ensure_rule(rule_id: str, level: str, score: str) -> int:
        if rule_id not in rule_indices:
            rule_indices[rule_id] = len(rules)
            rules.append(
                {
                    "id": rule_id,
                    "name": _rule_name(rule_id),
                    "shortDescription": {"text": _rule_description(rule_id)},
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "tags": ["security", "prompt-injection"],
                        "security-severity": score,
                    },
                }
            )
        else:
            rule = rules[rule_indices[rule_id]]
            current_level = rule["defaultConfiguration"]["level"]
            if _LEVEL_RANK.get(level, 0) > _LEVEL_RANK.get(current_level, 0):
                rule["defaultConfiguration"]["level"] = level
            if float(score) > float(rule["properties"]["security-severity"]):
                rule["properties"]["security-severity"] = score
        return rule_indices[rule_id]

    for finding in findings:
        level = severity_to_sarif_level(finding.severity)
        score = severity_to_security_severity(finding.severity)
        rule_idx = ensure_rule(finding.channel, level, score)
        physical: dict[str, Any] = {
            "artifactLocation": {
                "uri": _artifact_uri(finding.file, root),
            }
        }
        start_line = _parse_start_line(finding.location)
        if start_line is not None:
            physical["region"] = {"startLine": start_line}

        message_text = f"{finding.detail} ({finding.location})."
        if finding.snippet:
            message_text = f"{message_text} Untrusted snippet: {finding.snippet}"

        results.append(
            {
                "ruleId": finding.channel,
                "ruleIndex": rule_idx,
                "level": level,
                "message": {"text": message_text},
                "locations": [
                    {
                        "physicalLocation": physical,
                        "logicalLocations": [
                            {
                                "name": finding.location,
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "properties": {
                    "promptGuardSeverity": finding.severity.upper(),
                    "security-severity": score,
                    "channel": finding.channel,
                    "location": finding.location,
                },
            }
        )

    for entry in unscannable or []:
        rule_id = "scan_error"
        level = "error"
        score = SEVERITY_TO_SCORE["high"]
        rule_idx = ensure_rule(rule_id, level, score)
        err = entry.get("error", "Unknown scan error")
        file_path = entry.get("file", "")
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": level,
                "message": {"text": f"Failed to scan file: {err}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _artifact_uri(file_path, root),
                            }
                        }
                    }
                ],
                "properties": {
                    "promptGuardSeverity": "HIGH",
                    "security-severity": score,
                    "channel": rule_id,
                    "location": "scan",
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "prompt-guard",
                        "version": _tool_version(),
                        "informationUri": REPO_URL,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
