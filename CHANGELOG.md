# Changelog

## Unreleased

## 0.4.2 - 2026-12-06

- Added PyPI package metadata for distribution `prompt-guard-scanner` (installing the `prompt-guard` command) and a Trusted Publishing job; no behaviour change.

## 0.4.1 - 2026-12-06

- Changed: repository moved to the account `lzffelix`; no behaviour change besides URLs in SARIF output.

## 0.4.0 - 2026-12-06

- Add SARIF 2.1.0 output (`prompt-guard scan --format sarif`) mapping `HIGH` to `error`, `MEDIUM` to `warning`, and `SUSPECT`/`LOW` to `note`, with `security-severity` scores and offline OASIS schema validation in tests.
- Add `--exclude-dir` for recursive directory scans and a SHA-pinned composite GitHub Action (`action.yml`) with lockfile-based installation (`uv sync --frozen --no-dev`), default exclusions (`.git`, `.venv`, `node_modules`), optional SARIF upload, and a dogfooding workflow.
- Add a reproducible synthetic evaluation benchmark (`scripts/evaluate.py`, `docs/EVALUATION.md`) covering original and paraphrased payload sets plus quoted-injection and multilingual benign cases, guarded by two-sided baseline and doc-sync tests.
- Add project hygiene files (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates, `CODEOWNERS`, `dependabot.yml`), `docs/` documentation index, a tag-triggered GitHub Release workflow (`.github/workflows/release.yml`), and README badges.

## 0.3.0 - 2026-12-06

- Package the scanner and four-host hook as `prompt-guard scan` and `prompt-guard hook` in an installable wheel and source distribution.
- Keep the checkout scripts for existing invocations and move the agent skill to the standalone project.
- Exercise the console command, run the test suite on Linux and macOS in CI, and document standalone installation.

## 0.2.0

From the [upstream v0.2.0 release notes](https://github.com/lzffelix/skills/releases/tag/v0.2.0).

- Reduce false positives for script-toggled UI panels, short hidden labels, `@media print` rules, and white text on dark backgrounds in HTML, and for shading, single-character runs, and long non-prose metadata in DOCX.
- Rate a boundary `U+FEFF` LOW. Rate up to 10 `U+200B` zero-width spaces MEDIUM when the text has no injection or instruction wording.
- Report real-document measurements in the [README](README.md#false-positives-on-real-documents). HIGH false positives dropped from 12 to 3 in the first HTML sample, from 3 to 1 in the out-of-sample HTML set of 60, and from 3 to 2 in the out-of-sample DOCX set.
- Harden resource limits and output and add [SECURITY.md](SECURITY.md).
- The scanner cannot read legacy binary `.doc` files.
