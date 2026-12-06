# Repository rules

`AGENTS.md` is the source of truth for these rules. `CLAUDE.md` is a symlink to it.
Edit `AGENTS.md` when changing the rules.

## Development

- Never change behavior without tests that capture the change. Run the full suite with
  `uv run --managed-python --frozen pytest`.
- Preserve the scanner exit codes, hook event and decision formats, and legacy checkout
  commands unless a tested behavior change calls for an update. Keep environment variables,
  log defaults, and diagnostics documented.
- Generate test inputs. Keep credentials, personal paths, and private document contents or
  filenames out of the repository.
- Update `SKILL.md` when the commands, network access, or files read or written by the skill change.
- Write repository text, code comments, commit messages, and pull request text in English.
- Use imperatively phrased commit messages. Omit `Co-authored-by` and `Made-with` trailers
  unless explicitly requested. Use the owner's Git identity and leave Git configuration alone.

## Python

- Use uv with a uv-managed Python interpreter. Python 3.12 is the supported minimum.
- Commit `pyproject.toml`, `uv.lock`, and `.python-version`. Keep `.venv/` and `dist/` ignored.
- Install locked development dependencies with `uv sync --managed-python --frozen` and
  build distributions with `uv build --managed-python`.
- Put the Python package in `src/prompt_guard/`, checkout shims in `scripts/`, and tests in `tests/`.

## Naming

- Keep the CLI and skill names as `prompt-guard`, the PyPI distribution name as
  `prompt-guard-scanner`, and `prompt_guard` for the Python import package.
- Use lowercase snake_case for Python files and `test_<topic>.py` for test files.
- Use imperative lowercase kebab-case for branch names and `v<major>.<minor>.<patch>` for release tags.
