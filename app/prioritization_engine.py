
from typing import Any


# Initial research weights. These will be evaluated later.
WEIGHTS = {
    "cvss": 0.40,
    "epss": 0.35,
    "kev": 0.25,
}


def _valid_number(value: Any, minimum: float, maximum: float) -> bool:
    """Check whether a value is a valid numeric signal."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and minimum <= value <= maximum
    )


def prioritize_vulnerability(
    vulnerability: dict[str, Any]
) -> dict[str, Any]:
    """
    Calculate a transparent risk score using available signals.

    Expected optional fields:
        cvss_score: 0.0 to 10.0
        epss_score: 0.0 to 1.0
        kev_listed: True or False

    Missing signals are excluded and reported.
    """

    if not isinstance(vulnerability, dict):
        raise ValueError("Vulnerability must be a dictionary.")

    signals = {}
    reasons = []
    missing_signals = []

    # CVSS: normalize 0-10 into 0-100.
    cvss = vulnerability.get("cvss_score")

    if _valid_number(cvss, 0, 10):
        signals["cvss"] = float(cvss) * 10
        reasons.append(
            f"CVSS severity is {float(cvss):.1f}/10."
        )
    else:
        missing_signals.append("CVSS")

    # EPSS: normalize 0-1 into 0-100.
    epss = vulnerability.get("epss_score")

    if _valid_number(epss, 0, 1):
        signals["epss"] = float(epss) * 100
        reasons.append(
            f"EPSS estimates a {float(epss) * 100:.2f}% "
            "exploitation probability over 30 days."
        )
    else:
        missing_signals.append("EPSS")

    # KEV is a boolean intelligence signal.
    kev = vulnerability.get("kev_listed")

    if isinstance(kev, bool):
        signals["kev"] = 100.0 if kev else 0.0

        if kev:
            reasons.append(
                "Listed in CISA Known Exploited Vulnerabilities (KEV)."
            )
        else:
            reasons.append(
                "Not listed in the checked CISA KEV dataset."
            )
    else:
        missing_signals.append("CISA KEV")

    if not signals:
        return {
            "vulnerability_id": vulnerability.get("vulnerability_id"),
            "risk_score": None,
            "priority": "Insufficient data",
            "confidence_coverage": 0,
            "available_signals": [],
            "missing_signals": missing_signals,
            "explanation": [
                "No valid risk intelligence signals were available."
            ]
        }

    # Renormalize weights across available signals only.
    available_weight = sum(
        WEIGHTS[name] for name in signals
    )

    weighted_score = sum(
        signals[name] * WEIGHTS[name]
        for name in signals
    )

    risk_score = round(weighted_score / available_weight, 2)

    confidence_coverage = round(
        available_weight * 100, 2
    )

    if risk_score >= 80:
        priority = "Critical"
    elif risk_score >= 60:
        priority = "High"
    elif risk_score >= 40:
        priority = "Medium"
    else:
        priority = "Low"

    if missing_signals:
        reasons.append(
            "Partial assessment: missing " +
            ", ".join(missing_signals) + "."
        )
    else:
        reasons.append(
            "All three configured risk signals were available."
        )

    return {
        "vulnerability_id": vulnerability.get("vulnerability_id"),
        "component_name": vulnerability.get("component_name"),
        "component_version": vulnerability.get("component_version"),
        "risk_score": risk_score,
        "priority": priority,
        "confidence_coverage": confidence_coverage,
        "available_signals": list(signals.keys()),
        "missing_signals": missing_signals,
        "signal_scores": signals,
        "explanation": reasons
    }


def prioritize_scan(
    scan_result: dict[str, Any]
) -> dict[str, Any]:
    """Prioritize every vulnerability in an OSV scan result."""

    if not isinstance(scan_result, dict):
        raise ValueError("Scan result must be a dictionary.")

    prioritized = []
    results = scan_result.get("results", [])

    if not isinstance(results, list):
        raise ValueError("Scan results must be a list.")

    for component_result in results:
        if not isinstance(component_result, dict):
            continue

        vulnerabilities = component_result.get(
            "vulnerabilities", []
        )

        if not isinstance(vulnerabilities, list):
            continue

        for vulnerability in vulnerabilities:
            if isinstance(vulnerability, dict):
                prioritized.append(
                    prioritize_vulnerability(vulnerability)
                )

    prioritized.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"] if item["risk_score"] is not None else -1
        ),
        reverse=True
    )

    return {
        "total_vulnerabilities": len(prioritized),
        "assessed_vulnerabilities": sum(
            item["risk_score"] is not None
            for item in prioritized
        ),
        "unassessed_vulnerabilities": sum(
            item["risk_score"] is None
            for item in prioritized
        ),
        "prioritized_vulnerabilities": prioritized
    }
