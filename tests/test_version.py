from pathlib import Path

import pytest

import siem_with_llm

ROOT = Path(__file__).parents[1]


def test_version_matches_pyproject():
    tomllib = pytest.importorskip("tomllib")  # Python 3.11+
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["version"] == siem_with_llm.__version__ == "0.1.0"
    assert meta["project"]["license"] == "Apache-2.0"
    assert meta["project"]["license-files"] == ["LICENSE"]


def test_license_is_apache_2():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.lstrip().startswith("Apache License") and "Version 2.0, January 2004" in text


def test_changelog_has_this_version():
    assert f"## {siem_with_llm.__version__}" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
