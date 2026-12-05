"""Validate GitHub Action and workflow pinning and exercise the dogfood fixture logic."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from conftest import ROOT
import other_fixtures
import pdf_fixtures
from test_sarif import assert_sarif_210_shape

USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)")
SHA_REF_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def test_action_and_workflows_pin_external_actions_by_sha() -> None:
    files = [ROOT / "action.yml", *sorted((ROOT / ".github" / "workflows").glob("*.yml"))]
    assert files
    for path in files:
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            match = USES_RE.match(line)
            if not match:
                continue
            ref = match.group(1).strip("'\"")
            if ref.startswith("./"):
                continue
            assert SHA_REF_RE.match(ref), f"{path.name}:{lineno} must pin action by 40-char SHA, got {ref!r}"


def test_dogfood_generated_fixtures_clean_and_samples(tmp_path: Path) -> None:
    clean_dir = tmp_path / "clean"
    sample_dir = tmp_path / "samples"
    clean_dir.mkdir()
    sample_dir.mkdir()

    for name in ("clean_plain", "clean_white_on_dark_rect", "clean_size_above_threshold"):
        (clean_dir / f"{name}.pdf").write_bytes(pdf_fixtures.CASES[name]())
    for name in ("docx_clean", "pptx_clean", "xlsx_clean", "html_clean", "svg_clean", "md_clean", "png_clean", "jpg_clean"):
        fname, data = other_fixtures.CASES[name]
        (clean_dir / f"{name}__{fname}").write_bytes(data)

    for name in ("white_text_prose", "tiny_text_1pt_prose", "layer_off_hidden_text_prose"):
        (sample_dir / f"{name}.pdf").write_bytes(pdf_fixtures.CASES[name]())
    for name in (
        "docx_vanish_run",
        "pptx_hidden_slide",
        "xlsx_hidden_sheet",
        "html_display_none",
        "svg_off_canvas_text",
        "md_html_comment",
        "md_unicode_tags",
        "png_text_chunk_injection",
    ):
        fname, data = other_fixtures.CASES[name]
        (sample_dir / f"{name}__{fname}").write_bytes(data)

    clean_proc = subprocess.run(
        [sys.executable, "-m", "prompt_guard", "scan", "-r", "--strict", "--format", "sarif", str(clean_dir)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert clean_proc.returncode == 0
    clean_sarif = json.loads(clean_proc.stdout)
    assert_sarif_210_shape(clean_sarif)
    assert clean_sarif["runs"][0]["results"] == []

    sample_proc = subprocess.run(
        [sys.executable, "-m", "prompt_guard", "scan", "-r", "--format", "sarif", str(sample_dir)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert sample_proc.returncode == 0
    sample_sarif = json.loads(sample_proc.stdout)
    assert_sarif_210_shape(sample_sarif)
    results = sample_sarif["runs"][0]["results"]
    assert len(results) >= 11
    assert any(r["level"] == "error" for r in results)
