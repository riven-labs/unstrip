from pathlib import Path

import pytest

import unstrip

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"


def fixture_path(name: str) -> Path:
    """The fixture `name` under testdata/, or a skip when it is not built.
    testdata/build-fixtures.sh builds them."""
    path = TESTDATA / name
    if not path.exists():
        pytest.skip(f"{name} not built")
    return path


def fixture(name: str) -> unstrip.Binary:
    return unstrip.open(fixture_path(name))
