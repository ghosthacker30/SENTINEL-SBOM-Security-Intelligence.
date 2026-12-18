
import pytest
import requests

from app.nvd_client import (
    NVDAPIError,
    fetch_cve,
)


def mock_nvd_response():
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-12345",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Example test vulnerability."
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 8.8,
                                    "baseSeverity": "HIGH",
                                    "vectorString": "CVSS:3.1/AV:N"
                                }
                            }
                        ]
                    },
                    "published": "2024-01-01T00:00:00.000",
                    "lastModified": "2024-01-02T00:00:00.000",
                    "vulnStatus": "Analyzed",
                    "weaknesses": [
                        {
                            "description": [
                                {"lang": "en", "value": "CWE-79"}
                            ]
                        }
                    ],
                    "references": [
                        {"url": "https://example.com/advisory"}
                    ]
                }
            }
        ]
    }


class FakeResponse:

    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self.payload = payload or {}

    def json(self):
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(
                f"HTTP {self.status_code}"
            )


class FakeSession:

    def __init__(self, response):
        self.response = response
        self.last_request = None

    def get(self, *args, **kwargs):
        self.last_request = kwargs
        return self.response


def test_fetch_cve_normalizes_response():
    session = FakeSession(
        FakeResponse(payload=mock_nvd_response())
    )

    result = fetch_cve(
        "CVE-2024-12345",
        session=session
    )

    assert result["cve_id"] == "CVE-2024-12345"
    assert result["cvss"]["version"] == "3.1"
    assert result["cvss"]["score"] == 8.8
    assert result["cvss"]["severity"] == "HIGH"
    assert result["weaknesses"] == ["CWE-79"]
    assert result["source"] == "NVD"


def test_fetch_cve_returns_none_when_not_found():
    session = FakeSession(
        FakeResponse(payload={"vulnerabilities": []})
    )

    result = fetch_cve(
        "CVE-2024-12345",
        session=session
    )

    assert result is None


def test_invalid_cve_identifier():
    with pytest.raises(ValueError):
        fetch_cve("INVALID-CVE")


def test_nvd_rate_limit():
    session = FakeSession(
        FakeResponse(status_code=429)
    )

    with pytest.raises(NVDAPIError):
        fetch_cve(
            "CVE-2024-12345",
            session=session
        )


def test_api_key_is_sent_in_header():
    session = FakeSession(
        FakeResponse(payload={"vulnerabilities": []})
    )

    fetch_cve(
        "CVE-2024-12345",
        api_key="test-key",
        session=session
    )

    assert session.last_request["headers"]["apiKey"] == "test-key"
