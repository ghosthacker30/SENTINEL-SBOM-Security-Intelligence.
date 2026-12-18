
from app.prioritization_engine import (
    prioritize_vulnerability,
    prioritize_scan,
)


def test_all_signals_produce_score():
    vulnerability = {
        "vulnerability_id": "TEST-001",
        "cvss_score": 10.0,
        "epss_score": 1.0,
        "kev_listed": True
    }

    result = prioritize_vulnerability(vulnerability)

    assert result["risk_score"] == 100.0
    assert result["priority"] == "Critical"
    assert result["confidence_coverage"] == 100.0


def test_missing_signals_are_reported():
    vulnerability = {
        "vulnerability_id": "TEST-002",
        "cvss_score": 8.0
    }

    result = prioritize_vulnerability(vulnerability)

    assert result["risk_score"] == 80.0
    assert result["confidence_coverage"] == 40.0
    assert "EPSS" in result["missing_signals"]
    assert "CISA KEV" in result["missing_signals"]


def test_no_signals_returns_insufficient_data():
    vulnerability = {
        "vulnerability_id": "TEST-003"
    }

    result = prioritize_vulnerability(vulnerability)

    assert result["risk_score"] is None
    assert result["priority"] == "Insufficient data"


def test_scan_results_are_sorted_by_risk():
    scan_result = {
        "results": [
            {
                "vulnerabilities": [
                    {
                        "vulnerability_id": "LOW-001",
                        "cvss_score": 3.0
                    },
                    {
                        "vulnerability_id": "HIGH-001",
                        "cvss_score": 9.0
                    }
                ]
            }
        ]
    }

    result = prioritize_scan(scan_result)

    vulnerabilities = result["prioritized_vulnerabilities"]

    assert vulnerabilities[0]["vulnerability_id"] == "HIGH-001"
    assert vulnerabilities[1]["vulnerability_id"] == "LOW-001"
