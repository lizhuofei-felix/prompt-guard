# Releasing prompt-guard

## GitHub Release Workflow

Pushing a version tag matching `v*` (for example `v0.4.0`) triggers
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. Verifies that the pushed tag matches `v<project.version>` in [`pyproject.toml`](../pyproject.toml) and that the tagged commit is reachable on `origin/main`.
2. Installs locked dependencies (`uv sync --managed-python --frozen`) and runs the full test suite.
3. Builds the source distribution (`.tar.gz`) and wheel (`.whl`) with `uv build --managed-python`.
4. Installs the built wheel into a clean virtual environment and checks `prompt-guard --help`.
5. Creates a GitHub Release for the tag and attaches both distributions in `dist/`.
6. Uploads `dist/` as a workflow artifact, then runs the separate `publish-pypi` job (under the `pypi` environment with `id-token: write` only) to publish `prompt-guard-scanner` to PyPI via Trusted Publishing (OIDC).

Before tagging a release:

- Update `version` in [`pyproject.toml`](../pyproject.toml) and the fallback version in [`src/prompt_guard/sarif.py`](../src/prompt_guard/sarif.py), refresh `uv.lock` with `uv lock`, and document changes in [`CHANGELOG.md`](../CHANGELOG.md).
- Verify `uv lock --check`, `uv run --managed-python --frozen pytest`, `uv build --managed-python`, and `uvx twine check dist/*` pass locally.
- Create an annotated or signed tag following `v<major>.<minor>.<patch>` and push the tag.

## PyPI Trusted Publishing Setup

The PyPI distribution name is `prompt-guard-scanner` (installing the `prompt-guard` CLI command
and `prompt_guard` Python module). The `publish-pypi` job in
[`.github/workflows/release.yml`](../.github/workflows/release.yml) uses
[PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OIDC) with no long-lived API
tokens.

1. **GitHub environment `pypi`:** Configured in the repository settings (*Settings -> Environments ->
   `pypi`*) and limited to tags matching `v*`.
2. **PyPI Trusted Publisher:** Registered on PyPI (under *Your Account -> Publishing -> Add a new
   pending publisher* before the first release, or under the `prompt-guard-scanner` project's
   *Publishing* settings afterward) with these exact values:
   - **PyPI Project Name:** `prompt-guard-scanner`
   - **Owner:** `lzffelix`
   - **Repository name:** `prompt-guard`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`

Every external action in [`.github/workflows/release.yml`](../.github/workflows/release.yml)
(`actions/checkout`, `astral-sh/setup-uv`, `actions/upload-artifact`, `actions/download-artifact`,
and `pypa/gh-action-pypi-publish`) is pinned by its full 40-character commit SHA.
