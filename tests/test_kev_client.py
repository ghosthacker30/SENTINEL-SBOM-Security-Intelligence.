
import pytest
import requests

from app.kev_client import (
    KEVAPIError,
    fetch_kev_catalog,
    lookup_kev,
)


SAMPLE_CATALOG = {
    "catalogVersion": "test",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Example Vendor",
            "product": "Example Product",
            "vulnerabilityName": "Example vulnerability",
            "dateAdded": "2021-12-10",
            "requiredAction": "Apply vendor updates.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Unknown",
        }
    ],
}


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


def test_fetch_catalog_success():
    session = FakeSession(FakeResponse(SAMPLE_CATALOG))

    result = fetch_kev_catalog(session)

    assert len(result["vulnerabilities"]) == 1


def test_lookup_listed_cve():
    result = lookup_kev(
        "CVE-2021-44228",
        catalog=SAMPLE_CATALOG,
    )

    assert result["kev_listed"] is True
    assert result["vendor_project"] == "Example Vendor"


def test_lookup_unlisted_cve():
    result = lookup_kev(
        "CVE-2025-99999",
        catalog=SAMPLE_CATALOG,
    )

    assert result["kev_listed"] is False
    assert result["date_added"] is None


def test_invalid_cve():
    with pytest.raises(ValueError):
        lookup_kev("INVALID", catalog=SAMPLE_CATALOG)


def test_catalog_download_error():
    session = FakeSession(FakeResponse({}, status_code=500))

    with pytest.raises(KEVAPIError):
        fetch_kev_catalog(session)


def test_invalid_catalog_structure():
    session = FakeSession(FakeResponse({"unexpected": []}))

    with pytest.raises(KEVAPIError):
        fetch_kev_catalog(session)
