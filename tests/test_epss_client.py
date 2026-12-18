
import pytest
import requests

from app.epss_client import fetch_epss, EPSSAPIError


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code

    def json(self):
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("HTTP error")


class FakeSession:
    def __init__(self, response):
        self.response = response

    def get(self, *args, **kwargs):
        return self.response


def test_fetch_epss_success():
    session = FakeSession(FakeResponse({
        "data": [{
            "cve": "CVE-2021-44228",
            "epss": "0.95",
            "percentile": "0.99",
            "date": "2026-12-18"
        }]
    }))

    result = fetch_epss("CVE-2021-44228", session)

    assert result["cve_id"] == "CVE-2021-44228"
    assert result["epss_score"] == 0.95
    assert result["epss_percentile"] == 0.99


def test_fetch_epss_not_found():
    session = FakeSession(FakeResponse({"data": []}))

    assert fetch_epss("CVE-2021-44228", session) is None


def test_invalid_cve():
    with pytest.raises(ValueError):
        fetch_epss("INVALID-CVE")


def test_invalid_probability():
    session = FakeSession(FakeResponse({
        "data": [{
            "cve": "CVE-2021-44228",
            "epss": "1.5",
            "percentile": "0.99"
        }]
    }))

    with pytest.raises(EPSSAPIError):
        fetch_epss("CVE-2021-44228", session)


def test_api_error():
    session = FakeSession(
        FakeResponse({}, status_code=500)
    )

    with pytest.raises(EPSSAPIError):
        fetch_epss("CVE-2021-44228", session)
