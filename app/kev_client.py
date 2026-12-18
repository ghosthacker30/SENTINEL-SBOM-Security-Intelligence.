
"""Client for the official CISA Known Exploited Vulnerabilities catalog."""

from typing import Optional

import requests

KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

REQUEST_TIMEOUT = 30


class KEVAPIError(Exception):
    """Raised when the CISA KEV catalog cannot be retrieved or parsed."""


def fetch_kev_catalog(
    session: Optional[requests.Session] = None,
) -> dict:
    """Download and validate the official CISA KEV catalog."""

    client = session or requests.Session()

    try:
        response = client.get(
            KEV_CATALOG_URL,
            timeout=REQUEST_TIMEOUT,
            headers={"Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()

        if not isinstance(payload, dict):
            raise KEVAPIError("Unexpected CISA catalog format.")

        vulnerabilities = payload.get("vulnerabilities")

        if not isinstance(vulnerabilities, list):
            raise KEVAPIError(
                "CISA catalog does not contain a valid vulnerabilities list."
            )

        return payload

    except KEVAPIError:
        raise
    except requests.RequestException as exc:
        raise KEVAPIError(
            f"Could not download CISA KEV catalog: {exc}"
        ) from exc
    except (ValueError, TypeError) as exc:
        raise KEVAPIError(
            f"Could not parse CISA KEV catalog: {exc}"
        ) from exc


def lookup_kev(
    cve_id: str,
    catalog: Optional[dict] = None,
    session: Optional[requests.Session] = None,
) -> dict:
    """
    Look up a CVE in the CISA KEV catalog.

    A missing CVE means it is not listed in the retrieved catalog.
    A catalog retrieval failure raises KEVAPIError instead.
    """

    cve_id = cve_id.strip().upper()

    if not cve_id.startswith("CVE-"):
        raise ValueError(f"Invalid CVE identifier: {cve_id}")

    if catalog is None:
        catalog = fetch_kev_catalog(session=session)

    vulnerabilities = catalog.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise KEVAPIError("Invalid KEV catalog data.")

    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue

        if item.get("cveID", "").upper() == cve_id:
            return {
                "cve_id": cve_id,
                "kev_listed": True,
                "date_added": item.get("dateAdded"),
                "vendor_project": item.get("vendorProject"),
                "product": item.get("product"),
                "vulnerability_name": item.get("vulnerabilityName"),
                "required_action": item.get("requiredAction"),
                "due_date": item.get("dueDate"),
                "known_ransomware_campaign_use": item.get(
                    "knownRansomwareCampaignUse"
                ),
                "source": "CISA KEV",
            }

    return {
        "cve_id": cve_id,
        "kev_listed": False,
        "date_added": None,
        "vendor_project": None,
        "product": None,
        "vulnerability_name": None,
        "required_action": None,
        "due_date": None,
        "known_ransomware_campaign_use": None,
        "source": "CISA KEV",
    }
