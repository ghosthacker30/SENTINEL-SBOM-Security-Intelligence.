
import pytest

from app.intelligence_enrichment import (
    extract_cve_ids,
    enrich_vulnerability,
    enrich_scan,
)


def fake_nvd(cve_id):
    return {
        "cve_id": cve_id,
        "cvss": {
            "version": "3.1",
            "score": 8.8,
            "severity": "HIGH",
            "vector": "CVSS:3.1/AV:N",
        },
        "source": "NVD",
    }


def fake_epss(cve_id):
    return {
        "cve_id": cve_id,
        "epss_score": 0.75,
        "epss_percentile": 0.95,
        "source": "FIRST EPSS",
    }


def fake_kev(cve_id):
    return {
        "cve_id": cve_id,
        "kev_listed": True,
        "source": "CISA KEV",
    }


def test_extract_cve_ids_from_aliases():
    vulnerability = {
        "vulnerability_id": "GHSA-example",
        "aliases": [
            "CVE-2024-12345",
            "CVE-2024-12345",
            "GHSA-another",
        ],
    }

    assert extract_cve_ids(vulnerability) == ["CVE-2024-12345"]


def test_enrich_vulnerability_with_all_sources():
    vulnerability = {
        "vulnerability_id": "GHSA-example",
        "aliases": ["CVE-2024-12345"],
        "component_name": "example-package",
    }

    result = enrich_vulnerability(
        vulnerability,
        nvd_lookup=fake_nvd,
        epss_lookup=fake_epss,
        kev_lookup=fake_kev,
    )

    assert result["enrichment_status"] == "complete"
    assert result["cve_ids"] == ["CVE-2024-12345"]

    intelligence = result["cve_intelligence"][0]

    assert intelligence["nvd"]["data"]["cvss"]["score"] == 8.8
    assert intelligence["epss"]["data"]["epss_score"] == 0.75
    assert intelligence["kev"]["data"]["kev_listed"] is True


def test_no_cve_identifier():
    result = enrich_vulnerability({
        "vulnerability_id": "GHSA-example",
        "aliases": [],
    })

    assert result["enrichment_status"] == "no_cve_identifier"
    assert result["cve_intelligence"] == []


def test_missing_source_data_is_not_zero():
    result = enrich_vulnerability(
        {
            "vulnerability_id": "CVE-2024-12345",
            "aliases": [],
        },
        nvd_lookup=lambda cve: None,
        epss_lookup=lambda cve: None,
        kev_lookup=lambda cve: None,
    )

    intelligence = result["cve_intelligence"][0]

    assert intelligence["nvd"]["status"] == "not_found"
    assert intelligence["epss"]["status"] == "not_found"
    assert intelligence["kev"]["status"] == "not_found"
    assert intelligence["epss"]["data"] is None


def test_source_failure_is_reported():
    def failing_lookup(cve):
        raise RuntimeError("Service unavailable")

    result = enrich_vulnerability(
        {
            "vulnerability_id": "CVE-2024-12345",
            "aliases": [],
        },
        nvd_lookup=failing_lookup,
        epss_lookup=fake_epss,
        kev_lookup=fake_kev,
    )

    intelligence = result["cve_intelligence"][0]

    assert intelligence["nvd"]["status"] == "unavailable"
    assert intelligence["epss"]["status"] == "available"
    assert result["enrichment_status"] == "partial"


def test_enrich_scan_preserves_component_data():
    scan = {
        "source": "OSV",
        "components_total": 1,
        "results": [
            {
                "component_name": "example-package",
                "status": "completed",
                "vulnerabilities": [
                    {
                        "vulnerability_id": "OSV-TEST-1",
                        "aliases": ["CVE-2024-12345"],
                    }
                ],
            }
        ],
    }

    result = enrich_scan(
        scan,
        nvd_lookup=fake_nvd,
        epss_lookup=fake_epss,
        kev_lookup=fake_kev,
    )

    assert result["components_total"] == 1
    assert result["results"][0]["component_name"] == "example-package"
    assert result["results"][0]["vulnerabilities"][0][
        "enrichment_status"
    ] == "complete"


def test_duplicate_cve_is_queried_once_per_source():
    calls = {"nvd": 0, "epss": 0, "kev": 0}

    def nvd(cve):
        calls["nvd"] += 1
        return fake_nvd(cve)

    def epss(cve):
        calls["epss"] += 1
        return fake_epss(cve)

    def kev(cve):
        calls["kev"] += 1
        return fake_kev(cve)

    scan = {
        "results": [
            {
                "vulnerabilities": [
                    {
                        "vulnerability_id": "OSV-1",
                        "aliases": ["CVE-2024-12345"],
                    },
                    {
                        "vulnerability_id": "OSV-2",
                        "aliases": ["CVE-2024-12345"],
                    },
                ]
            }
        ]
    }

    enrich_scan(
        scan,
        nvd_lookup=nvd,
        epss_lookup=epss,
        kev_lookup=kev,
    )

    assert calls == {"nvd": 1, "epss": 1, "kev": 1}
