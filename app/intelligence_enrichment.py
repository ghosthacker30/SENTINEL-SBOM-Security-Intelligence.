
"""Correlate OSV findings with NVD, FIRST EPSS and CISA KEV."""

import re
from typing import Any, Callable

from app.nvd_client import fetch_cve
from app.epss_client import fetch_epss
from app.kev_client import lookup_kev


CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def extract_cve_ids(vulnerability: dict[str, Any]) -> list[str]:
    """Extract unique CVE IDs from an OSV ID and its aliases."""

    identifiers = [
        vulnerability.get("vulnerability_id"),
        *vulnerability.get("aliases", []),
    ]

    found = set()

    for identifier in identifiers:
        if isinstance(identifier, str):
            for match in CVE_PATTERN.findall(identifier):
                found.add(match.upper())

    return sorted(found)


def _safe_lookup(
    source_name: str,
    lookup: Callable,
    cve_id: str,
) -> dict[str, Any]:
    """Call an intelligence source and preserve its result status."""

    try:
        result = lookup(cve_id)

        # Cached lookups already return normalized status records.
        if (
            isinstance(result, dict)
            and result.get("status") in {
                "available", "not_found", "unavailable"
            }
            and "data" in result
        ):
            return result

        if result is None:
            return {
                "status": "not_found",
                "data": None,
                "error": None,
            }

        return {
            "status": "available",
            "data": result,
            "error": None,
        }

    except Exception as exc:
        return {
            "status": "unavailable",
            "data": None,
            "error": f"{source_name} lookup failed: {exc}",
        }



def enrich_vulnerability(
    vulnerability: dict[str, Any],
    nvd_lookup: Callable = fetch_cve,
    epss_lookup: Callable = fetch_epss,
    kev_lookup: Callable = lookup_kev,
) -> dict[str, Any]:
    """
    Enrich one OSV finding using every CVE ID found in its aliases.

    Source errors are retained separately. Missing data is never
    converted into a zero score or a negative exploitation finding.
    """

    enriched = dict(vulnerability)
    cve_ids = extract_cve_ids(vulnerability)

    enriched["cve_ids"] = cve_ids
    enriched["cve_intelligence"] = []

    if not cve_ids:
        enriched["enrichment_status"] = "no_cve_identifier"
        return enriched

    for cve_id in cve_ids:
        nvd_result = _safe_lookup(
            "NVD", nvd_lookup, cve_id
        )
        epss_result = _safe_lookup(
            "EPSS", epss_lookup, cve_id
        )
        kev_result = _safe_lookup(
            "CISA KEV", kev_lookup, cve_id
        )

        enriched["cve_intelligence"].append({
            "cve_id": cve_id,
            "nvd": nvd_result,
            "epss": epss_result,
            "kev": kev_result,
        })

    statuses = [
        record[source]["status"]
        for record in enriched["cve_intelligence"]
        for source in ("nvd", "epss", "kev")
    ]

    if all(status == "available" for status in statuses):
        enriched["enrichment_status"] = "complete"
    elif all(status == "unavailable" for status in statuses):
        enriched["enrichment_status"] = "unavailable"
    else:
        enriched["enrichment_status"] = "partial"

    return enriched


def enrich_scan(
    osv_scan: dict[str, Any],
    nvd_lookup: Callable = fetch_cve,
    epss_lookup: Callable = fetch_epss,
    kev_lookup: Callable = lookup_kev,
) -> dict[str, Any]:
    """Enrich every vulnerability in an OSV scan result."""

    if not isinstance(osv_scan, dict):
        raise ValueError("OSV scan result must be a dictionary.")

    results = osv_scan.get("results")

    if not isinstance(results, list):
        raise ValueError("OSV scan result must contain a results list.")

    enriched_results = []
    cache = {}

    for component_result in results:
        if not isinstance(component_result, dict):
            enriched_results.append(component_result)
            continue

        component_copy = dict(component_result)
        vulnerabilities = component_result.get("vulnerabilities", [])

        if not isinstance(vulnerabilities, list):
            component_copy["enrichment_error"] = (
                "Invalid vulnerabilities list."
            )
            enriched_results.append(component_copy)
            continue

        enriched_vulnerabilities = []

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                enriched_vulnerabilities.append(vulnerability)
                continue

            cve_ids = extract_cve_ids(vulnerability)

            # Cache each CVE's source results to avoid repeated API calls.
            def cached_lookup(source, lookup, cve_id):
                key = (source, cve_id)

                if key not in cache:
                    cache[key] = _safe_lookup(
                        source, lookup, cve_id
                    )

                return cache[key]

            def cached_nvd(cve_id):
                return cached_lookup("NVD", nvd_lookup, cve_id)

            def cached_epss(cve_id):
                return cached_lookup("EPSS", epss_lookup, cve_id)

            def cached_kev(cve_id):
                return cached_lookup("CISA KEV", kev_lookup, cve_id)

            enriched_vulnerability = enrich_vulnerability(
                vulnerability,
                nvd_lookup=cached_nvd,
                epss_lookup=cached_epss,
                kev_lookup=cached_kev,
            )

            enriched_vulnerabilities.append(enriched_vulnerability)

        component_copy["vulnerabilities"] = enriched_vulnerabilities
        enriched_results.append(component_copy)

    output = dict(osv_scan)
    output["results"] = enriched_results
    output["enrichment"] = {
        "sources": ["OSV", "NVD", "FIRST EPSS", "CISA KEV"],
        "unique_cves_queried": len({
            cve_id
            for component in enriched_results
            if isinstance(component, dict)
            for vulnerability in component.get("vulnerabilities", [])
            if isinstance(vulnerability, dict)
            for cve_id in vulnerability.get("cve_ids", [])
        }),
        "source_errors": sum(
            1
            for component in enriched_results
            if isinstance(component, dict)
            for vulnerability in component.get("vulnerabilities", [])
            if isinstance(vulnerability, dict)
            for record in vulnerability.get("cve_intelligence", [])
            for source in ("nvd", "epss", "kev")
            if record[source]["status"] == "unavailable"
        ),
    }

    return output
