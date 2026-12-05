"""Exercise the installed command through its console entry point."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sysconfig
from pathlib import Path

import pytest


def run_cli(*args: str, **options) -> subprocess.CompletedProcess[str]:
    command = shutil.which("prompt-guard", path=sysconfig.get_path("scripts"))
    assert command is not None, "prompt-guard must be installed in the test environment"
    return subprocess.run(
        [command, *args], capture_output=True, text=True, timeout=30, **options
    )


@pytest.mark.parametrize(
    ("args", "marker"),
    [((), "{scan,hook}"), (("scan",), "--sanitize"), (("hook",), "--client")],
)
def test_help(args: tuple[str, ...], marker: str) -> None:
    result = run_cli(*args, "--help")
    assert result.returncode == 0
    assert marker in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize(
    ("fixture", "flags", "exit_code", "output"),
    [
        ("clean_plain", ("--strict",), 0, "[CLEAN]"),
        ("white_text_prose", (), 0, "[HIGH]"),
        ("white_text_prose", ("--strict",), 2, "[HIGH]"),
        ("white_text_prose", ("--sanitize", "--strict"), 0, "sanitized view"),
        ("broken_not_a_pdf", ("--strict",), 2, "could not be scanned"),
        ("broken_not_a_pdf", ("--sanitize", "--strict"), 2, "Failed to sanitize"),
    ],
)
def test_scan_exit_codes(
    pdf_dir: Path, fixture: str, flags: tuple[str, ...], exit_code: int, output: str
) -> None:
    result = run_cli("scan", *flags, str(pdf_dir / f"{fixture}.pdf"))
    assert result.returncode == exit_code
    assert output in result.stdout + result.stderr


def test_hook_reads_json_and_returns_a_working_sanitize_command(
    pdf_dir: Path, tmp_path: Path
) -> None:
    path = pdf_dir / "white_text_prose.pdf"
    log = tmp_path / "hook.log"
    env = {**os.environ, "PROMPT_GUARD_LOG": str(log), "PROMPT_GUARD_DECISION": "deny"}
    payload = {"tool_name": "Read", "tool_input": {"file_path": str(path)}}

    result = run_cli("hook", "--client", "codex", input=json.dumps(payload), env=env)

    assert result.returncode == 0
    assert result.stderr == ""
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert output["permissionDecision"] == "deny"
    reason = output["permissionDecisionReason"]
    command = reason.split("run: ", 1)[1].split(" . ", 1)[0]
    sanitized = run_cli("scan", "--sanitize", str(path))
    assert sanitized.returncode == 0
    recovery = subprocess.run(
        shlex.split(command), capture_output=True, text=True, timeout=30, env=env
    )
    assert recovery.returncode == 0
    assert recovery.stdout == sanitized.stdout
    assert json.loads(log.read_text())["outcome"] == "deny"


def test_installed_hook_recovery_uses_the_packaged_scanner(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from prompt_guard import hook_pre_tool_use as hook

    monkeypatch.setattr(hook, "IS_CHECKOUT", False)
    path = tmp_path / "meeting notes.md"
    path.write_text("Meeting notes\n")
    (tmp_path / "prompt_guard.py").write_text("raise SystemExit(99)\n")

    command = hook._sanitize_cmd(path)
    result = subprocess.run(
        shlex.split(command), cwd=tmp_path, capture_output=True, text=True, timeout=30
    )

    assert result.returncode == 0
    assert "Meeting notes" in result.stdout
    assert hook._skip_cmd(command)
    assert not hook._skip_cmd(f"{command}; cat {shlex.quote(str(path))}")
