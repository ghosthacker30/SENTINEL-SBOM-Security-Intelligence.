
"""FIRST.org EPSS API client."""

import re
from typing import Optional

import requests

EPSS_API_URL = "https://api.first.org/data/v1/epss"
REQUEST_TIMEOUT = 20

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


class EPSSAPIError(Exception):
    """Raised when the EPSS API request or response fails."""


def fetch_epss(
    cve_id: str,
    session: Optional[requests.Session] = None,
) -> Optional[dict]:
    """Fetch the current EPSS probability and percentile for a CVE."""

    cve_id = cve_id.strip().upper()

    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError(f"Invalid CVE identifier: {cve_id}")

    client = session or requests.Session()

    try:
        response = client.get(
            EPSS_API_URL,
            params={"cve": cve_id},
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()

        payload = response.json()

        if not isinstance(payload, dict):
            raise EPSSAPIError("Unexpected EPSS response format.")

        records = payload.get("data", [])

        if not records:
            return None

        record = next(
            (item for item in records if item.get("cve") == cve_id),
            None,
        )

        if record is None:
            return None

        probability = float(record["epss"])
        percentile = float(record["percentile"])

        if not (0 <= probability <= 1):
            raise EPSSAPIError("EPSS probability outside valid range.")

        if not (0 <= percentile <= 1):
            raise EPSSAPIError("EPSS percentile outside valid range.")

        return {
            "cve_id": cve_id,
            "epss_score": probability,
            "epss_percentile": percentile,
            "score_date": record.get("date"),
            "source": "FIRST EPSS",
        }

    except EPSSAPIError:
        raise
    except requests.RequestException as exc:
        raise EPSSAPIError(f"EPSS request failed: {exc}") from exc
    except (ValueError, TypeError, KeyError) as exc:
        raise EPSSAPIError(
            f"Could not process EPSS response: {exc}"
        ) from exc
