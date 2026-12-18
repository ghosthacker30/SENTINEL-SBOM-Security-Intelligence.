
import json
from pathlib import Path
from typing import Any


class SBOMParseError(Exception):
    """Raised when an SBOM cannot be parsed or validated."""


def _extract_licenses(component: dict[str, Any]) -> list[str]:
    """Extract declared license identifiers or names."""
    licenses = []

    for entry in component.get("licenses", []):
        if not isinstance(entry, dict):
            continue

        license_data = entry.get("license", {})

        if isinstance(license_data, dict):
            identifier = license_data.get("id")
            name = license_data.get("name")

            if identifier or name:
                licenses.append(identifier or name)

    return licenses


def _extract_supplier(component: dict[str, Any]) -> str | None:
    """Extract supplier name when available."""
    supplier = component.get("supplier")

    if isinstance(supplier, dict):
        return supplier.get("name")

    if isinstance(supplier, str):
        return supplier

    return None


def _extract_components(
    components: list,
    warnings: list[str],
    parent: str | None = None
) -> list[dict[str, Any]]:
    """Recursively extract top-level and nested components."""
    extracted = []

    for index, component in enumerate(components):
        if not isinstance(component, dict):
            warnings.append(
                f"Skipped invalid component at index {index}."
            )
            continue

        name = component.get("name")

        if not isinstance(name, str) or not name.strip():
            warnings.append(
                f"Skipped component at index {index}: missing name."
            )
            continue

        extracted.append({
            "name": name,
            "version": component.get("version"),
            "type": component.get("type"),
            "purl": component.get("purl"),
            "bom_ref": component.get("bom-ref"),
            "supplier": _extract_supplier(component),
            "licenses": _extract_licenses(component),
            "scope": component.get("scope"),
            "parent": parent
        })

        nested = component.get("components", [])

        if isinstance(nested, list):
            extracted.extend(
                _extract_components(
                    nested,
                    warnings,
                    parent=name
                )
            )
        elif nested is not None:
            warnings.append(
                f"Invalid nested components field in {name}."
            )

    return extracted


def parse_sbom(file_path: str | Path) -> dict[str, Any]:
    """
    Parse a CycloneDX JSON SBOM.

    Returns metadata, extracted components and parsing warnings.
    This function does not perform vulnerability matching.
    """
    path = Path(file_path)

    if not path.exists():
        raise SBOMParseError(f"SBOM file not found: {path}")

    if not path.is_file():
        raise SBOMParseError(f"Path is not a file: {path}")

    if path.suffix.lower() != ".json":
        raise SBOMParseError(
            "Unsupported file extension. Expected a CycloneDX JSON file."
        )

    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise SBOMParseError(
            f"Invalid JSON: {exc.msg} at line {exc.lineno}, "
            f"column {exc.colno}."
        ) from exc
    except OSError as exc:
        raise SBOMParseError(f"Unable to read SBOM: {exc}") from exc

    if not isinstance(data, dict):
        raise SBOMParseError("SBOM root must be a JSON object.")

    if data.get("bomFormat") != "CycloneDX":
        raise SBOMParseError(
            "Unsupported SBOM format. Expected CycloneDX."
        )

    spec_version = data.get("specVersion")

    if not isinstance(spec_version, str) or not spec_version:
        raise SBOMParseError(
            "Missing or invalid CycloneDX specVersion."
        )

    raw_components = data.get("components", [])

    if not isinstance(raw_components, list):
        raise SBOMParseError(
            "The CycloneDX components field must be a list."
        )

    warnings = []

    components = _extract_components(
        raw_components,
        warnings
    )

    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        metadata = {}

    application = metadata.get("component", {})
    if not isinstance(application, dict):
        application = {}

    return {
        "format": "CycloneDX",
        "spec_version": spec_version,
        "serial_number": data.get("serialNumber"),
        "bom_version": data.get("version"),
        "application": {
            "name": application.get("name"),
            "version": application.get("version")
        },
        "components": components,
        "component_count": len(components),
        "warnings": warnings
    }
