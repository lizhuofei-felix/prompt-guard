# Changelog

## Unreleased

- Package the scanner and four-host hook as `prompt-guard scan` and `prompt-guard hook` in an installable wheel and source distribution.
- Keep the checkout scripts for existing invocations and move the agent skill to the standalone project.
- Exercise the console command, run the test suite on Linux and macOS in CI, and document standalone installation.

## 0.2.0

- Add the deterministic scanner for documents, images and text, a sanitized visible-text view, and PreToolUse and prompt-event hooks for Claude Code, Codex, Cursor and Antigravity.
- Use pdfminer.six and pypdf for PDF layout and object extraction.
- Treat files beyond resource limits or with parse errors as unscannable. Include unscannable files in JSON and make `--strict` apply to sanitization failures.
- Reduce false positives for benign script-toggled HTML panels, print-only rules, white text on dark backgrounds, short hidden Word runs, non-prose Office metadata and limited benign zero-width spaces.
- Document the real-document false-positive measurements and publish a vulnerability reporting policy.
