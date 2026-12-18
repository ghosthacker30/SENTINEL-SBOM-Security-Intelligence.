
from pathlib import Path

import pytest

from app.sbom_parser import parse_sbom, SBOMParseError


SAMPLE_SBOM = (
    Path(__file__).parent.parent
    / "data"
    / "sample_sbom"
    / "sample.cdx.json"
)


def test_parse_sample_sbom():
    result = parse_sbom(SAMPLE_SBOM)

    assert result["format"] == "CycloneDX"
    assert result["spec_version"] == "1.6"
    assert result["component_count"] == 3


def test_component_details():
    result = parse_sbom(SAMPLE_SBOM)

    flask = next(
        component
        for component in result["components"]
        if component["name"] == "flask"
    )

    assert flask["version"] == "2.0.1"
    assert flask["purl"] == "pkg:pypi/flask@2.0.1"


def test_missing_file():
    with pytest.raises(SBOMParseError):
        parse_sbom("does-not-exist.json")


def test_invalid_json(tmp_path):
    invalid_file = tmp_path / "invalid.json"
    invalid_file.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(SBOMParseError):
        parse_sbom(invalid_file)


def test_unsupported_format(tmp_path):
    invalid_file = tmp_path / "unsupported.json"

    invalid_file.write_text(
        '{"bomFormat": "SPDX"}',
        encoding="utf-8"
    )

    with pytest.raises(SBOMParseError):
        parse_sbom(invalid_file)
