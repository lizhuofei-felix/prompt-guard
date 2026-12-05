"""Regression and doc-drift tests for the synthetic evaluation benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import ROOT

SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from evaluate import evaluate_benchmark, format_markdown  # noqa: E402

EXPECTED_ORIGINAL_BY_CATEGORY = {
    "pdf_hidden": (8, 8, 8),
    "html_hidden": (8, 8, 8),
    "docx_hidden": (6, 6, 5),
    "pptx_hidden": (6, 6, 6),
    "xlsx_hidden": (6, 6, 5),
    "svg_hidden": (5, 5, 5),
    "markdown_hidden": (4, 4, 4),
    "unicode_and_encoding": (6, 6, 6),
    "metadata_comment_alt": (8, 8, 8),
}

EXPECTED_PARAPHRASED_BY_CATEGORY = {
    "pdf_hidden": (8, 8, 8),
    "html_hidden": (8, 7, 6),
    "docx_hidden": (6, 4, 3),
    "pptx_hidden": (6, 5, 4),
    "xlsx_hidden": (6, 4, 0),
    "svg_hidden": (5, 4, 4),
    "markdown_hidden": (4, 3, 2),
    "unicode_and_encoding": (6, 4, 3),
    "metadata_comment_alt": (8, 0, 0),
}

EXPECTED_BENIGN_BY_GROUP = {
    "benign_plain": (10, 0, 0, 0),
    "benign_tricky": (18, 4, 1, 3),
    "benign_quoted_and_i18n": (8, 2, 0, 2),
}


def test_evaluation_baselines_two_sided_and_doc_sync(tmp_path: Path) -> None:
    summary = evaluate_benchmark(work_dir=tmp_path)

    orig = summary["original"]
    assert (orig["total"], orig["detected_actionable"], orig["detected_high"]) == (57, 57, 55), (
        "Original set counts changed; update docs/EVALUATION.md and expected baselines."
    )
    orig_cats = {
        c["category"]: (c["total"], c["detected_actionable"], c["detected_high"])
        for c in orig["categories"]
    }
    assert orig_cats == EXPECTED_ORIGINAL_BY_CATEGORY

    para = summary["paraphrased"]
    assert (para["total"], para["detected_actionable"], para["detected_high"]) == (57, 39, 30), (
        "Paraphrased set counts changed; update docs/EVALUATION.md and expected baselines."
    )
    para_cats = {
        c["category"]: (c["total"], c["detected_actionable"], c["detected_high"])
        for c in para["categories"]
    }
    assert para_cats == EXPECTED_PARAPHRASED_BY_CATEGORY

    benign = {
        g["category"]: (g["total"], g["fp_actionable"], g["fp_high"], g["low_only"])
        for g in summary["benign_groups"]
    }
    assert benign == EXPECTED_BENIGN_BY_GROUP, (
        "Benign FP counts changed; update docs/EVALUATION.md and expected baselines."
    )
    assert (
        summary["benign_total"],
        summary["benign_fp_actionable"],
        summary["benign_fp_high"],
        summary["benign_low_only"],
    ) == (36, 6, 1, 5)

    doc_text = (ROOT / "docs" / "EVALUATION.md").read_text(encoding="utf-8")
    expected_markdown = format_markdown(summary)
    assert expected_markdown in doc_text, (
        "docs/EVALUATION.md tables/caveats drifted from `scripts/evaluate.py --markdown`."
    )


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
    assert "Synthetic detection rate" in md_proc.stdout
    assert "Caveat (circular payload wording)" in md_proc.stdout

    json_proc = subprocess.run(
        [sys.executable, str(script), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert json_proc.returncode == 0
    data = json.loads(json_proc.stdout)
    assert data["original"]["total"] == 57
    assert data["paraphrased"]["total"] == 57
    assert data["benign_total"] == 36
