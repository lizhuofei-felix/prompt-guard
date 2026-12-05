# Contributing to prompt-guard

Thank you for helping improve `prompt-guard`.

## Setup

Python 3.12 or newer and [uv](https://docs.astral.sh/uv/) are required:

```bash
git clone https://github.com/lizhuofei-felix/prompt-guard.git
cd prompt-guard
uv sync --managed-python --frozen
uv run --managed-python --frozen pytest
```

## Making Changes

- **Branches:** Create a short, descriptive branch in imperative lowercase kebab-case (for example `add-sarif-output`).
- **Tests:** Every behavior change or bug fix must include tests that verify the change. Run the full suite with `uv run --managed-python --frozen pytest`.
- **Synthetic inputs only:** Generate all test and benchmark fixtures in code. Never commit real personal documents, proprietary files, private filenames, personal paths, or credentials.
- **Compatibility:** Preserve existing CLI exit codes, `--json` structure, hook event/decision formats, and `scripts/scan.py` / `scripts/hook_pre_tool_use.py` checkout entry points unless a tested change intentionally updates them.
- **Documentation:** Update `SKILL.md` whenever CLI flags, network behavior, or files read/written by the scanner or hook change. Update `docs/EVALUATION.md` and `tests/test_evaluation.py` if evaluation baselines change.
- **Commit messages:** Write concise, imperative English commit messages (for example `Add SARIF 2.1.0 output format`).
- **Action pinning:** Pin every external GitHub Action in `action.yml` and `.github/workflows/` to a full 40-character commit SHA.

## Reporting Bugs and False Positives

- Use the [Bug report](.github/ISSUE_TEMPLATE/bug_report.yml) or [False positive report](.github/ISSUE_TEMPLATE/false_positive.yml) issue templates.
- Do **not** attach real documents or private data to issues or pull requests. Provide a minimal synthetic reproduction instead.
- For security vulnerabilities, bypasses, or parser crashes/DoS vectors, follow [SECURITY.md](SECURITY.md) and report privately via GitHub Security Advisories.

## Code of Conduct

Participation in this repository is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
