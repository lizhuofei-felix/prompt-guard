# Releasing prompt-guard

## GitHub Release Workflow

Pushing a version tag matching `v*` (for example `v0.4.0`) triggers
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. Verifies that the pushed tag matches `v<project.version>` in [`pyproject.toml`](../pyproject.toml) and that the tagged commit is reachable on `origin/main`.
2. Installs locked dependencies (`uv sync --managed-python --frozen`) and runs the full test suite.
3. Builds the source distribution (`.tar.gz`) and wheel (`.whl`) with `uv build --managed-python`.
4. Installs the built wheel into a clean virtual environment and checks `prompt-guard --help`.
5. Creates a GitHub Release for the tag and attaches both distributions in `dist/`.

Before tagging a release:

- Update `version` in [`pyproject.toml`](../pyproject.toml) and document changes in [`CHANGELOG.md`](../CHANGELOG.md).
- Verify `uv lock --check` and `uv run --managed-python --frozen pytest` pass locally.
- Create an annotated or signed tag following `v<major>.<minor>.<patch>` and push the tag.

## Enabling PyPI Trusted Publishing Later

PyPI upload is intentionally not enabled in the release workflow. To publish to PyPI later without
long-lived API tokens, configure [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/)
(OIDC):

1. On PyPI (under the `prompt-guard` project's *Publishing* settings, or *Pending Publishers* before
   the first release), add a GitHub publisher with:
   - **Owner:** `lizhuofei-felix`
   - **Repository:** `prompt-guard`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi` (recommended; configure a matching GitHub Actions environment with
     required reviewers if you want manual release approval)
2. Upload `dist/` as a build artifact from the `release` job (using `actions/upload-artifact` pinned
   by SHA), then add a separate `publish-pypi` job:

   ```yaml
   publish-pypi:
     needs: release
     runs-on: ubuntu-latest
     environment: pypi
     permissions:
       id-token: write
     steps:
       - uses: actions/download-artifact@<full-commit-sha>
         with:
           name: dist
           path: dist/
       - uses: pypa/gh-action-pypi-publish@<full-commit-sha>
   ```

Pin every external action (`actions/upload-artifact`, `actions/download-artifact`,
`pypa/gh-action-pypi-publish`) by its full 40-character commit SHA.
