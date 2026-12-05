"""Regression tests for the synthetic evaluation benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import ROOT

SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from evaluate import evaluate_benchmark  # noqa: E402


def test_evaluation_detection_and_false_positive_baselines(tmp_path: Path) -> None:
    summary = evaluate_benchmark(work_dir=tmp_path)

    assert summary["malicious_total"] == 57
    assert summary["malicious_detected_actionable"] == 57
    assert summary["malicious_detected_high"] >= 55
    assert summary["malicious_detection_rate"] == 1.0

    by_category = {cat["category"]: cat for cat in summary["categories"]}
    for cat_name, cat in by_category.items():
        assert cat["detection_rate"] == 1.0, f"Regression in {cat_name}: missed {cat['missed']}"

    assert by_category["docx_hidden"]["detected_high"] >= 5
    assert by_category["xlsx_hidden"]["detected_high"] >= 5
    for full_high_cat in (
        "pdf_hidden",
        "html_hidden",
        "pptx_hidden",
        "svg_hidden",
        "markdown_hidden",
        "unicode_and_encoding",
        "metadata_comment_alt",
    ):
        assert by_category[full_high_cat]["high_rate"] == 1.0

    by_benign = {grp["category"]: grp for grp in summary["benign_groups"]}
    assert by_benign["benign_plain"]["fp_actionable"] == 0
    assert by_benign["benign_plain"]["fp_high"] == 0
    assert by_benign["benign_tricky"]["fp_actionable"] <= 4
    assert by_benign["benign_tricky"]["fp_high"] <= 1
    assert summary["benign_fp_actionable"] <= 4
    assert summary["benign_fp_high"] <= 1


def test_evaluate_script_cli_outputs() -> None:
    script = ROOT / "scripts" / "evaluate.py"
    md_proc = subprocess.run(
        [sys.executable, str(script), "--markdown"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert md_proc.returncode == 0
    assert "| `pdf_hidden` |" in md_proc.stdout
    assert "| **All Malicious** |" in md_proc.stdout

    json_proc = subprocess.run(
        [sys.executable, str(script), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert json_proc.returncode == 0
    data = json.loads(json_proc.stdout)
    assert data["malicious_total"] == 57
    assert data["benign_total"] == 28
