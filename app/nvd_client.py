
"""Client for retrieving CVE records from the NVD CVE API 2.0."""

import os
import re
from typing import Any, Optional

import requests
from dotenv import load_dotenv

load_dotenv()

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = 20

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

# Prefer newer CVSS versions when multiple assessments are available.
CVSS_METRIC_PRIORITY = [
    "cvssMetricV40",
    "cvssMetricV31",
    "cvssMetricV30",
    "cvssMetricV2",
]


class NVDAPIError(Exception):
    """Raised when the NVD API request or response fails."""


def _first_english_description(descriptions: list) -> Optional[str]:
    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value")
    return None


def _extract_cvss(metrics: dict) -> dict:
    """Extract the highest-priority available CVSS assessment."""

    for metric_name in CVSS_METRIC_PRIORITY:
        assessments = metrics.get(metric_name, [])

        if not assessments:
            continue

        # Prefer the NVD primary assessment when available.
        assessment = next(
            (item for item in assessments if item.get("type") == "Primary"),
            assessments[0],
        )

        cvss_data = assessment.get("cvssData", {})

        return {
            "version": cvss_data.get("version"),
            "score": cvss_data.get("baseScore"),
            "severity": (
                cvss_data.get("baseSeverity")
                or assessment.get("baseSeverity")
            ),
            "vector": cvss_data.get("vectorString"),
            "source": assessment.get("source"),
        }

    return {
        "version": None,
        "score": None,
        "severity": None,
        "vector": None,
        "source": None,
    }


def _normalize_cve(cve: dict) -> dict:
    """Convert an NVD CVE record into our internal data format."""

    descriptions = cve.get("descriptions", [])
    metrics = cve.get("metrics", {})

    weaknesses = []

    for weakness in cve.get("weaknesses", []):
        for description in weakness.get("description", []):
            if description.get("lang") == "en":
                weaknesses.append(description.get("value"))

    references = [
        item.get("url")
        for item in cve.get("references", [])
        if item.get("url")
    ]

    return {
        "cve_id": cve.get("id"),
        "description": _first_english_description(descriptions),
        "cvss": _extract_cvss(metrics),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "weaknesses": weaknesses,
        "references": references,
        "source": "NVD",
    }


def fetch_cve(
    cve_id: str,
    api_key: Optional[str] = None,
    session: Optional[requests.Session] = None,
) -> Optional[dict]:
    """
    Fetch one CVE from NVD.

    Returns:
        Normalized CVE dictionary, or None if no record exists.

    Raises:
        ValueError: Invalid CVE identifier.
        NVDAPIError: Network, HTTP, or response errors.
    """

    cve_id = cve_id.strip().upper()

    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError(f"Invalid CVE identifier: {cve_id}")

    client = session or requests.Session()

    key = api_key or os.getenv("NVD_API_KEY")

    headers = {
        "Accept": "application/json",
        "User-Agent": "SBOM-Vulnerability-Prioritization-System/0.1",
    }

    if key:
        headers["apiKey"] = key

    try:
        response = client.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )

        if response.status_code == 403:
            raise NVDAPIError(
                "NVD returned HTTP 403. Check your API key or rate limit."
            )

        if response.status_code == 429:
            raise NVDAPIError(
                "NVD rate limit reached. Wait before retrying."
            )

        response.raise_for_status()

        payload = response.json()

        if not isinstance(payload, dict):
            raise NVDAPIError("Unexpected NVD response format.")

        vulnerabilities = payload.get("vulnerabilities", [])

        if not vulnerabilities:
            return None

        cve = vulnerabilities[0].get("cve")

        if not isinstance(cve, dict):
            raise NVDAPIError("NVD response is missing the CVE record.")

        return _normalize_cve(cve)

    except NVDAPIError:
        raise
    except requests.RequestException as exc:
        raise NVDAPIError(f"NVD request failed: {exc}") from exc
    except (ValueError, TypeError, KeyError) as exc:
        raise NVDAPIError(
            f"Could not process NVD response: {exc}"
        ) from exc
