"""Shared fixtures. The fixture builders live next to this file."""

from __future__ import annotations

from pathlib import Path

import pytest

import other_fixtures
import pdf_fixtures

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def pdf_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("pdfs")
    for name, build in {**pdf_fixtures.CASES, **pdf_fixtures.BROKEN}.items():
        (directory / f"{name}.pdf").write_bytes(build())
    return directory


@pytest.fixture(scope="session")
def other_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("other")
    for key, (name, data) in other_fixtures.CASES.items():
        (directory / f"{key}__{name}").write_bytes(data)
    return directory


def signature(findings) -> frozenset[str]:  # noqa: ANN001
    return frozenset(f"{f.channel}:{f.severity}" for f in findings)
