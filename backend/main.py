
import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from app.sbom_parser import parse_sbom, SBOMParseError
from app.vulnerability_scanner import scan_sbom
from app.intelligence_enrichment import enrich_scan
from app.prioritization_engine import prioritize_vulnerability
from app.kev_client import (
    fetch_kev_catalog,
    lookup_kev,
    KEVAPIError,
)


MAX_UPLOAD_SIZE = 10 * 1024 * 1024

app = FastAPI(
    title="SENTINEL SBOM Security Intelligence API",
    description="Explainable SBOM vulnerability scanning and prioritization.",
    version="1.0.0",
)

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "FRONTEND_ORIGINS",
        "http://localhost:3000"
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def safe_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def build_prioritized_results(enriched_scan: dict) -> list[dict]:
    """
    Build consolidated, explainable risk findings.

    Duplicate OSV advisories are grouped by component PURL,
    component version, and CVE ID.

    Original advisory IDs, aliases, fixed versions and references
    are retained in the consolidated finding.
    """

    grouped = {}

    enrichment_rank = {
        "complete": 3,
        "partial": 2,
        "unavailable": 1,
        "no_cve_identifier": 0,
    }

    for component in enriched_scan.get("results", []):
        if not isinstance(component, dict):
            continue

        vulnerabilities = component.get("vulnerabilities", [])

        if not isinstance(vulnerabilities, list):
            continue

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue

            intelligence = vulnerability.get("cve_intelligence", [])

            if not isinstance(intelligence, list):
                intelligence = []

            # Keep records without CVE intelligence rather than dropping them.
            cve_records = intelligence if intelligence else [None]

            for intelligence_item in cve_records:

                if isinstance(intelligence_item, dict):
                    cve_id = intelligence_item.get("cve_id")
                else:
                    cve_id = None

                advisory_id = vulnerability.get("vulnerability_id")

                purl = (
                    vulnerability.get("purl")
                    or component.get("purl")
                )

                component_name = (
                    vulnerability.get("component_name")
                    or component.get("component_name")
                )

                component_version = (
                    vulnerability.get("component_version")
                    or component.get("component_version")
                )

                # Prefer PURL as the component identity.
                component_identity = (
                    purl
                    or component_name
                    or "unknown-component"
                )

                if cve_id:
                    grouping_key = (
                        component_identity,
                        component_version,
                        cve_id,
                    )
                else:
                    # Do not accidentally merge unrelated records
                    # that have no CVE identifier.
                    grouping_key = (
                        component_identity,
                        component_version,
                        "OSV",
                        advisory_id,
                    )

                if grouping_key not in grouped:
                    grouped[grouping_key] = {
                        "vulnerability_id": cve_id or advisory_id,
                        "component_name": component_name,
                        "component_version": component_version,
                        "purl": purl,
                        "osv_ids": [],
                        "aliases": [],
                        "fixed_versions": [],
                        "references": [],
                        "cve_intelligence": None,
                        "enrichment_status": vulnerability.get(
                            "enrichment_status"
                        ),
                    }

                record = grouped[grouping_key]

                # Preserve all associated OSV advisory identifiers.
                if (
                    isinstance(advisory_id, str)
                    and advisory_id
                    and advisory_id not in record["osv_ids"]
                ):
                    record["osv_ids"].append(advisory_id)

                # Preserve all aliases.
                aliases = vulnerability.get("aliases", [])

                if isinstance(aliases, list):
                    for alias in aliases:
                        if (
                            isinstance(alias, str)
                            and alias
                            and alias not in record["aliases"]
                        ):
                            record["aliases"].append(alias)

                # Preserve all fixed versions.
                fixed_versions = vulnerability.get(
                    "fixed_versions", []
                )

                if isinstance(fixed_versions, list):
                    for fixed in fixed_versions:
                        if (
                            isinstance(fixed, str)
                            and fixed
                            and fixed not in record["fixed_versions"]
                        ):
                            record["fixed_versions"].append(fixed)

                # Preserve all references.
                references = vulnerability.get("references", [])

                if isinstance(references, list):
                    for reference in references:
                        if (
                            isinstance(reference, str)
                            and reference
                            and reference not in record["references"]
                        ):
                            record["references"].append(reference)

                # Retain the best available enrichment status.
                incoming_status = vulnerability.get(
                    "enrichment_status"
                )
                current_status = record.get("enrichment_status")

                if enrichment_rank.get(
                    incoming_status, 0
                ) > enrichment_rank.get(current_status, 0):
                    record["enrichment_status"] = incoming_status

                # Use the most informative intelligence record.
                if isinstance(intelligence_item, dict):
                    current_intelligence = record.get(
                        "cve_intelligence"
                    )

                    def intelligence_quality(value):
                        if not isinstance(value, dict):
                            return -1

                        return sum(
                            safe_dict(value.get(source)).get("status")
                            == "available"
                            for source in ("nvd", "epss", "kev")
                        )

                    if intelligence_quality(
                        intelligence_item
                    ) > intelligence_quality(current_intelligence):
                        record["cve_intelligence"] = intelligence_item

    prioritized = []

    for item in grouped.values():

        intelligence = item.pop("cve_intelligence")
        intelligence = safe_dict(intelligence)

        nvd = safe_dict(intelligence.get("nvd"))
        epss = safe_dict(intelligence.get("epss"))
        kev = safe_dict(intelligence.get("kev"))

        nvd_data = safe_dict(nvd.get("data"))
        epss_data = safe_dict(epss.get("data"))
        kev_data = safe_dict(kev.get("data"))

        cvss = safe_dict(nvd_data.get("cvss"))

        risk_input = {
            "vulnerability_id": item["vulnerability_id"],
            "component_name": item["component_name"],
            "component_version": item["component_version"],
        }

        if nvd.get("status") == "available":
            score = cvss.get("score")

            if (
                isinstance(score, (int, float))
                and not isinstance(score, bool)
            ):
                risk_input["cvss_score"] = score

        if epss.get("status") == "available":
            score = epss_data.get("epss_score")

            if (
                isinstance(score, (int, float))
                and not isinstance(score, bool)
            ):
                risk_input["epss_score"] = score

        if kev.get("status") == "available":
            listed = kev_data.get("kev_listed")

            if isinstance(listed, bool):
                risk_input["kev_listed"] = listed

        result = prioritize_vulnerability(risk_input)

        result.update({
            "osv_id": (
                item["osv_ids"][0]
                if item["osv_ids"]
                else None
            ),
            "osv_ids": item["osv_ids"],
            "osv_advisory_count": len(item["osv_ids"]),
            "aliases": item["aliases"],
            "fixed_versions": item["fixed_versions"],
            "references": item["references"],
            "purl": item["purl"],
            "enrichment_status": item["enrichment_status"],
            "source_status": {
                "NVD": nvd.get("status", "not_available"),
                "EPSS": epss.get("status", "not_available"),
                "CISA KEV": kev.get("status", "not_available"),
            },
        })

        prioritized.append(result)

    prioritized.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"]
            if item["risk_score"] is not None else -1,
        ),
        reverse=True,
    )

    return prioritized


@app.get("/")
def root():
    return {
        "name": "SENTINEL SBOM Security Intelligence API",
        "status": "online",
        "version": "1.0.0",
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "SENTINEL API",
    }


@app.post("/api/scan")
def scan_uploaded_sbom(file: UploadFile = File(...)):
    """Parse, scan, enrich, and prioritize an uploaded CycloneDX JSON SBOM."""

    filename = file.filename or ""

    if Path(filename).suffix.lower() != ".json":
        raise HTTPException(
            status_code=400,
            detail="Please upload a CycloneDX JSON SBOM file.",
        )

    temp_path = None

    try:
        content = file.file.read(MAX_UPLOAD_SIZE + 1)

        if not content:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty.",
            )

        if len(content) > MAX_UPLOAD_SIZE:
            raise HTTPException(
                status_code=413,
                detail="File exceeds the 10 MB upload limit.",
            )

        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".json",
            delete=False,
        ) as temp_file:
            temp_file.write(content)
            temp_path = temp_file.name

        parsed_sbom = parse_sbom(temp_path)
        components = parsed_sbom.get("components", [])

        if not isinstance(components, list):
            raise HTTPException(
                status_code=422,
                detail="The SBOM parser did not return a valid component list.",
            )

        osv_result = scan_sbom(components)

        # Fetch the CISA catalog once and reuse it for this scan.
        kev_catalog = None
        kev_error = None

        try:
            kev_catalog = fetch_kev_catalog()
        except KEVAPIError as exc:
            kev_error = exc

        def cached_kev_lookup(cve_id: str):
            if kev_error is not None:
                raise KEVAPIError(str(kev_error))

            return lookup_kev(cve_id, catalog=kev_catalog)

        enriched_result = enrich_scan(
            osv_result,
            kev_lookup=cached_kev_lookup,
        )

        prioritized = build_prioritized_results(enriched_result)

        assessed = [
            item for item in prioritized
            if item.get("risk_score") is not None
        ]

        priority_counts = {
            level: sum(
                item.get("priority") == level
                for item in prioritized
            )
            for level in ("Critical", "High", "Medium", "Low")
        }

        return {
            "status": "completed",
            "sbom": {
                "format": parsed_sbom.get("format"),
                "spec_version": parsed_sbom.get("spec_version"),
                "application": parsed_sbom.get("application"),
                "component_count": parsed_sbom.get("component_count"),
                "warnings": parsed_sbom.get("warnings", []),
            },
            "scan_summary": {
                "components_total": osv_result.get(
                    "components_total", 0
                ),
                "components_scanned": osv_result.get(
                    "components_scanned", 0
                ),
                "components_skipped": osv_result.get(
                    "components_skipped", 0
                ),
                "components_with_errors": osv_result.get(
                    "components_with_errors", 0
                ),

                # Original OSV advisory record count.
                "total_vulnerabilities": osv_result.get(
                    "total_vulnerabilities", 0
                ),
                "raw_osv_advisory_records": osv_result.get(
                    "total_vulnerabilities", 0
                ),

                # Consolidated component-CVE finding count.
                "unique_vulnerability_findings": len(prioritized),

                "assessed_vulnerabilities": len(assessed),
                "unassessed_vulnerabilities": (
                    len(prioritized) - len(assessed)
                ),
                "priority_counts": priority_counts,
            },
            "prioritized_findings": prioritized,

            # Original OSV records remain available for traceability.
            "scan_results": osv_result,
            "intelligence_results": enriched_result,
        }

    except HTTPException:
        raise

    except SBOMParseError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"SBOM parsing failed: {exc}",
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Scan failed: {exc}",
        ) from exc

    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)

        file.file.close()
