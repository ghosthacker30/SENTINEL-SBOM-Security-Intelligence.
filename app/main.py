import json
import os
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

from app.sbom_parser import parse_sbom, SBOMParseError
from app.vulnerability_scanner import scan_sbom
from app.intelligence_enrichment import enrich_scan
from app.prioritization_engine import prioritize_vulnerability
from app.kev_client import fetch_kev_catalog, lookup_kev


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Sentinel | SBOM Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ============================================================
# CUSTOM CSS
# ============================================================

st.markdown("""
<style>

/* ---------- GLOBAL ---------- */

.stApp {
    background: #08111f;
    color: #e6edf7;
}

[data-testid="stHeader"] {
    background: rgba(8, 17, 31, 0.95);
}

.block-container {
    max-width: 1500px;
    padding: 2rem 2.5rem 3rem 2.5rem;
}

h1, h2, h3, h4 {
    color: #f0f6ff !important;
    font-weight: 700 !important;
}

p, label, li {
    color: #bdcbe0;
}

.stCaption {
    color: #8297b5 !important;
}

/* ---------- SIDEBAR ---------- */

[data-testid="stSidebar"] {
    background: #0d192b;
    border-right: 1px solid #1d3049;
}

[data-testid="stSidebar"] .block-container {
    padding: 1.5rem 1rem;
}

/* ---------- BRAND ---------- */

.brand {
    font-size: 25px;
    font-weight: 850;
    letter-spacing: 1px;
    color: #f1f7ff;
    margin-bottom: 3px;
}

.brand span {
    color: #29c9f2;
}

.brand-subtitle {
    font-size: 11px;
    color: #8297b5;
    letter-spacing: 2px;
    margin-bottom: 22px;
}

/* ---------- TOP HEADER ---------- */

.top-header {
    background: linear-gradient(110deg, #11233a, #102b40);
    border: 1px solid #24425e;
    border-radius: 17px;
    padding: 23px 26px;
    margin-bottom: 24px;
}

.top-header h1 {
    font-size: 27px;
    margin: 0;
}

.top-header p {
    color: #9db2cb;
    margin: 7px 0 0 0;
}

/* ---------- METRIC CARDS ---------- */

[data-testid="stMetric"] {
    background: linear-gradient(145deg, #14263c, #101e31);
    border: 1px solid #263e59;
    border-radius: 15px;
    padding: 19px 20px;
    min-height: 115px;
}

[data-testid="stMetricLabel"] {
    color: #9cb2cc !important;
    font-size: 13px !important;
}

[data-testid="stMetricValue"] {
    color: #36d5f4 !important;
    font-size: 29px !important;
    font-weight: 800 !important;
}

/* ---------- BUTTONS ---------- */

.stButton > button {
    background: linear-gradient(100deg, #087ce8, #06b6d4);
    color: white !important;
    border: 0;
    border-radius: 9px;
    padding: 11px 17px;
    font-weight: 700;
    min-height: 42px;
    transition: 0.2s ease;
}

.stButton > button:hover {
    box-shadow: 0 0 18px rgba(6, 182, 212, 0.35);
    border: 1px solid #55dff8;
}

.stDownloadButton > button {
    background: #142b43;
    color: #dff8ff !important;
    border: 1px solid #28628a;
    border-radius: 9px;
    font-weight: 650;
    min-height: 42px;
}

/* ---------- FILE UPLOADER ---------- */

[data-testid="stFileUploader"] {
    background: #112238;
    border: 1px dashed #2e85ac;
    border-radius: 14px;
    padding: 16px;
}

/* ---------- SELECTBOX / INPUT ---------- */

.stSelectbox div[data-baseweb="select"] > div,
.stTextInput input {
    background: #14263b;
    color: #e6edf7;
    border-color: #2a4561;
    border-radius: 9px;
}

/* ---------- EXPANDERS ---------- */

[data-testid="stExpander"] {
    background: #101f32;
    border: 1px solid #263d58;
    border-radius: 12px;
    margin-bottom: 9px;
}

/* ---------- DATAFRAME ---------- */

[data-testid="stDataFrame"] {
    border: 1px solid #263e59;
    border-radius: 12px;
}

/* ---------- SECTION LABEL ---------- */

.section-label {
    color: #36d5f4;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin-bottom: 8px;
}

/* ---------- SOURCE CARDS ---------- */

.source-card {
    background: #12243a;
    border: 1px solid #263e59;
    border-radius: 12px;
    padding: 15px;
    margin-bottom: 10px;
}

.source-name {
    color: #e7f2ff;
    font-weight: 750;
    font-size: 14px;
}

.source-desc {
    color: #8fa7c2;
    font-size: 12px;
    margin-top: 5px;
}

/* ---------- ALERTS ---------- */

[data-testid="stAlert"] {
    border-radius: 11px;
}

/* ---------- DIVIDERS ---------- */

hr {
    border-color: #263d57 !important;
}

/* ---------- FOOTER ---------- */

.footer {
    color: #7188a5;
    text-align: center;
    font-size: 12px;
    padding: 20px 0;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def safe_dict(value):
    return value if isinstance(value, dict) else {}


def build_prioritized_results(enriched_scan):
    """Build risk records from the actual enriched intelligence."""

    prioritized = []

    for component in enriched_scan.get("results", []):
        if not isinstance(component, dict):
            continue

        for vulnerability in component.get("vulnerabilities", []):
            if not isinstance(vulnerability, dict):
                continue

            intelligence = vulnerability.get("cve_intelligence", [])

            if not intelligence:
                prioritized.append(
                    prioritize_vulnerability({
                        "vulnerability_id": vulnerability.get(
                            "vulnerability_id"
                        ),
                        "component_name": vulnerability.get(
                            "component_name"
                        ),
                        "component_version": vulnerability.get(
                            "component_version"
                        ),
                    })
                )
                continue

            for item in intelligence:
                nvd = safe_dict(item.get("nvd"))
                epss = safe_dict(item.get("epss"))
                kev = safe_dict(item.get("kev"))

                nvd_data = safe_dict(nvd.get("data"))
                epss_data = safe_dict(epss.get("data"))
                kev_data = safe_dict(kev.get("data"))

                cvss = safe_dict(nvd_data.get("cvss"))

                risk_input = {
                    "vulnerability_id": item.get("cve_id"),
                    "component_name": vulnerability.get(
                        "component_name"
                    ),
                    "component_version": vulnerability.get(
                        "component_version"
                    ),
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

                record = prioritize_vulnerability(risk_input)

                record["osv_id"] = vulnerability.get(
                    "vulnerability_id"
                )

                record["enrichment_status"] = vulnerability.get(
                    "enrichment_status"
                )

                record["source_status"] = {
                    "NVD": nvd.get("status"),
                    "EPSS": epss.get("status"),
                    "CISA KEV": kev.get("status"),
                }

                prioritized.append(record)

    prioritized.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"]
            if item["risk_score"] is not None else -1,
        ),
        reverse=True,
    )

    return prioritized


def make_report_dataframe(findings):
    rows = []

    for item in findings:
        rows.append({
            "Vulnerability": item.get("vulnerability_id"),
            "Component": item.get("component_name"),
            "Version": item.get("component_version"),
            "Risk Score": item.get("risk_score"),
            "Priority": item.get("priority"),
            "Coverage (%)": item.get("confidence_coverage"),
        })

    return pd.DataFrame(rows)


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown("""
    <div class="brand">SENTINEL<span>.</span></div>
    <div class="brand-subtitle">SBOM SECURITY INTELLIGENCE</div>
    """, unsafe_allow_html=True)

    st.divider()

    st.markdown("### Navigation")

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Scan SBOM",
            "Vulnerability Findings",
            "Intelligence Sources",
            "Reports",
        ],
        label_visibility="collapsed",
    )

    st.divider()

    st.markdown("### Intelligence Engine")

    st.markdown("""
    <div class="source-card">
        <div class="source-name">OSV DATABASE</div>
        <div class="source-desc">Open-source vulnerability intelligence</div>
    </div>
    <div class="source-card">
        <div class="source-name">NVD</div>
        <div class="source-desc">CVE and CVSS information</div>
    </div>
    <div class="source-card">
        <div class="source-name">FIRST EPSS</div>
        <div class="source-desc">Exploit prediction probability</div>
    </div>
    <div class="source-card">
        <div class="source-name">CISA KEV</div>
        <div class="source-desc">Known exploited vulnerabilities</div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    st.caption("Research prototype | Version 0.1")


# ============================================================
# COMMON HEADER
# ============================================================

st.markdown("""
<div class="top-header">
    <h1>🛡️ SBOM Vulnerability Intelligence</h1>
    <p>
        Context-aware vulnerability analysis and explainable
        risk prioritization for software supply chains.
    </p>
</div>
""", unsafe_allow_html=True)


# ============================================================
# SCAN PAGE
# ============================================================

if page == "Scan SBOM":

    st.markdown(
        '<div class="section-label">SBOM ANALYSIS</div>',
        unsafe_allow_html=True,
    )

    st.header("Analyze your software components")

    st.write(
        "Upload a CycloneDX JSON Software Bill of Materials "
        "to begin vulnerability analysis."
    )

    uploaded_file = st.file_uploader(
        "Choose your CycloneDX JSON file",
        type=["json"],
        help="Only CycloneDX JSON files are supported by this parser.",
    )

    if uploaded_file is not None:

        st.success(
            f"Selected: {uploaded_file.name} "
            f"({uploaded_file.size:,} bytes)"
        )

        if st.button("🚀 Start Security Analysis", type="primary"):

            with st.status(
                "Running SBOM security analysis...",
                expanded=True,
            ) as status:

                try:
                    st.write("Parsing CycloneDX SBOM...")

                    with tempfile.TemporaryDirectory() as temp_dir:

                        sbom_path = Path(temp_dir) / "uploaded_sbom.json"

                        sbom_path.write_bytes(
                            uploaded_file.getvalue()
                        )

                        parsed = parse_sbom(sbom_path)

                        if not parsed["components"]:
                            raise ValueError(
                                "No valid components were found."
                            )

                        st.write(
                            f"Found {parsed['component_count']} components."
                        )

                        st.write("Querying OSV vulnerability database...")

                        osv_result = scan_sbom(
                            parsed["components"]
                        )

                        st.write("Preparing CISA KEV intelligence...")

                        # Download the catalog once and reuse it.
                        # If unavailable, preserve the failure status.
                        try:
                            kev_catalog = fetch_kev_catalog()
                        except Exception:
                            kev_catalog = None

                        def app_kev_lookup(cve_id):
                            if kev_catalog is None:
                                raise RuntimeError(
                                    "CISA KEV catalog could not be downloaded."
                                )

                            return lookup_kev(
                                cve_id,
                                catalog=kev_catalog,
                            )

                        st.write(
                            "Enriching findings using NVD, EPSS and CISA KEV..."
                        )

                        enriched_result = enrich_scan(
                            osv_result,
                            kev_lookup=app_kev_lookup,
                        )

                        st.write("Calculating explainable risk scores...")

                        findings = build_prioritized_results(
                            enriched_result
                        )

                        final_result = {
                            "application": parsed["application"],
                            "sbom": {
                                "format": parsed["format"],
                                "spec_version": parsed["spec_version"],
                                "component_count": parsed[
                                    "component_count"
                                ],
                                "warnings": parsed["warnings"],
                            },
                            "osv_scan": enriched_result,
                            "prioritization": {
                                "total_findings": len(findings),
                                "findings": findings,
                            },
                        }

                        st.session_state["analysis_result"] = (
                            final_result
                        )

                        status.update(
                            label="Analysis process finished.",
                            state="complete",
                            expanded=False,
                        )

                except SBOMParseError as exc:
                    status.update(
                        label="SBOM parsing failed.",
                        state="error",
                    )
                    st.error(str(exc))

                except Exception as exc:
                    status.update(
                        label="Analysis failed.",
                        state="error",
                    )
                    st.error(
                        f"{type(exc).__name__}: {exc}"
                    )


# ============================================================
# GET SAVED ANALYSIS
# ============================================================

result = st.session_state.get("analysis_result")

if page == "Overview":

    st.markdown(
        '<div class="section-label">SECURITY OVERVIEW</div>',
        unsafe_allow_html=True,
    )

    st.header("Dashboard Overview")

    if not result:

        st.info(
            "No analysis is available yet. Navigate to "
            "'Scan SBOM' and upload a CycloneDX JSON file."
        )

        st.markdown("### Analysis workflow")

        col1, col2, col3 = st.columns(3)

        with col1:
            st.markdown("#### 01 · Import")
            st.write("Upload a CycloneDX software bill of materials.")

        with col2:
            st.markdown("#### 02 · Analyze")
            st.write("Query vulnerability intelligence sources.")

        with col3:
            st.markdown("#### 03 · Prioritize")
            st.write("Review explainable risk assessments.")

    else:

        sbom = result["sbom"]
        osv = result["osv_scan"]
        findings = result["prioritization"]["findings"]

        critical = sum(
            item["priority"] == "Critical" for item in findings
        )
        high = sum(
            item["priority"] == "High" for item in findings
        )
        medium = sum(
            item["priority"] == "Medium" for item in findings
        )
        low = sum(
            item["priority"] == "Low" for item in findings
        )
        unassessed = sum(
            item["risk_score"] is None for item in findings
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Components", sbom["component_count"])
        c2.metric(
            "Components Scanned",
            osv["components_scanned"],
        )
        c3.metric(
            "Vulnerabilities",
            osv["total_vulnerabilities"],
        )
        c4.metric(
            "Scan Errors",
            osv["components_with_errors"],
        )

        st.divider()

        st.subheader("Risk Priority Distribution")

        a, b, c, d, e = st.columns(5)

        a.metric("Critical", critical)
        b.metric("High", high)
        c.metric("Medium", medium)
        d.metric("Low", low)
        e.metric("Unassessed", unassessed)

        st.subheader("Priority Distribution")

        distribution = pd.DataFrame({
            "Priority": [
                "Critical",
                "High",
                "Medium",
                "Low",
                "Unassessed",
            ],
            "Findings": [
                critical,
                high,
                medium,
                low,
                unassessed,
            ],
        })

        st.bar_chart(
            distribution.set_index("Priority"),
            y="Findings",
        )

        st.subheader("Component Scan Status")

        s1, s2, s3 = st.columns(3)

        s1.metric("Completed", osv["components_scanned"])
        s2.metric("Skipped", osv["components_skipped"])
        s3.metric("Errors", osv["components_with_errors"])

        if osv["components_with_errors"] > 0:
            st.warning(
                "Some component lookups failed. "
                "A failed lookup is not evidence of a clean component."
            )

        if sbom["warnings"]:
            with st.expander("SBOM parsing warnings"):
                for warning in sbom["warnings"]:
                    st.write(f"- {warning}")


# ============================================================
# VULNERABILITY FINDINGS
# ============================================================

if page == "Vulnerability Findings":

    st.markdown(
        '<div class="section-label">RISK INTELLIGENCE</div>',
        unsafe_allow_html=True,
    )

    st.header("Vulnerability Findings")

    if not result:

        st.info("Run an SBOM analysis first.")

    else:

        findings = result["prioritization"]["findings"]

        if not findings:

            st.success(
                "No vulnerability records were returned by the OSV scan."
            )

        else:

            dataframe = make_report_dataframe(findings)

            search = st.text_input(
                "Search by CVE or component",
                placeholder="Example: CVE-2024 or flask",
            )

            priority_filter = st.selectbox(
                "Filter by priority",
                [
                    "All",
                    "Critical",
                    "High",
                    "Medium",
                    "Low",
                    "Insufficient data",
                ],
            )

            filtered = dataframe.copy()

            if search:
                mask = (
                    filtered["Vulnerability"].fillna("").str.contains(
                        search,
                        case=False,
                        regex=False,
                    )
                    |
                    filtered["Component"].fillna("").str.contains(
                        search,
                        case=False,
                        regex=False,
                    )
                )
                filtered = filtered[mask]

            if priority_filter != "All":
                if priority_filter == "Insufficient data":
                    filtered = filtered[
                        filtered["Priority"] == "Insufficient data"
                    ]
                else:
                    filtered = filtered[
                        filtered["Priority"] == priority_filter
                    ]

            st.dataframe(
                filtered,
                use_container_width=True,
                hide_index=True,
            )

            st.caption(
                f"Showing {len(filtered)} of {len(dataframe)} records."
            )

            st.divider()

            st.subheader("Detailed Risk Explanations")

            for index, finding in enumerate(findings):

                if (
                    search
                    and search.lower() not in str(
                        finding.get("vulnerability_id", "")
                    ).lower()
                    and search.lower() not in str(
                        finding.get("component_name", "")
                    ).lower()
                ):
                    continue

                if (
                    priority_filter != "All"
                    and finding.get("priority") != priority_filter
                    and not (
                        priority_filter == "Insufficient data"
                        and finding.get("risk_score") is None
                    )
                ):
                    continue

                label = (
                    f"{finding.get('vulnerability_id')} | "
                    f"{finding.get('component_name')} | "
                    f"{finding.get('priority')}"
                )

                with st.expander(label):

                    left, right = st.columns(2)

                    left.write(
                        f"**Risk score:** "
                        f"{finding.get('risk_score')}"
                    )
                    left.write(
                        f"**Priority:** {finding.get('priority')}"
                    )

                    right.write(
                        f"**Signal coverage:** "
                        f"{finding.get('confidence_coverage')}%"
                    )
                    right.write(
                        f"**Version:** "
                        f"{finding.get('component_version')}"
                    )

                    st.write("**Available signals**")
                    st.write(
                        finding.get("available_signals", [])
                    )

                    st.write("**Missing signals**")
                    st.write(
                        finding.get("missing_signals", [])
                    )

                    st.write("**Why this score was assigned**")

                    for reason in finding.get("explanation", []):
                        st.write(f"- {reason}")

                    if finding.get("source_status"):
                        st.write("**Intelligence source status**")
                        st.json(finding["source_status"])


# ============================================================
# INTELLIGENCE SOURCES
# ============================================================

if page == "Intelligence Sources":

    st.markdown(
        '<div class="section-label">THREAT INTELLIGENCE</div>',
        unsafe_allow_html=True,
    )

    st.header("Intelligence Sources")

    source_descriptions = [
        (
            "OSV",
            "Open Source Vulnerabilities",
            "Package-level vulnerability matching using versioned PURLs.",
        ),
        (
            "NVD",
            "National Vulnerability Database",
            "CVE descriptions, CVSS scores and severity information.",
        ),
        (
            "FIRST EPSS",
            "Exploit Prediction Scoring System",
            "Estimates the probability of exploitation within the next 30 days.",
        ),
        (
            "CISA KEV",
            "Known Exploited Vulnerabilities",
            "Identifies CVEs included in CISA's known exploited catalog.",
        ),
    ]

    for name, title, description in source_descriptions:

        st.markdown(
            f"""
            <div class="source-card">
                <div class="source-name">{name} — {title}</div>
                <div class="source-desc">{description}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.divider()

    if result:

        enrichment = result["osv_scan"].get("enrichment", {})

        st.subheader("Current Analysis Source Summary")

        st.write(
            "Unique CVE identifiers queried: "
            f"**{enrichment.get('unique_cves_queried', 0)}**"
        )

        st.write(
            "Source lookup errors: "
            f"**{enrichment.get('source_errors', 0)}**"
        )

        st.caption(
            "Source errors and missing records are kept distinct. "
            "Unavailable data is not treated as a negative finding."
        )

    else:
        st.info("Run an SBOM analysis to view source summary information.")


# ============================================================
# REPORTS
# ============================================================

if page == "Reports":

    st.markdown(
        '<div class="section-label">EXPORT CENTER</div>',
        unsafe_allow_html=True,
    )

    st.header("Security Analysis Reports")

    if not result:

        st.info("No report is available. Analyze an SBOM first.")

    else:

        json_data = json.dumps(
            result,
            indent=2,
            default=str,
        )

        findings = result["prioritization"]["findings"]

        csv_data = make_report_dataframe(
            findings
        ).to_csv(index=False)

        st.subheader("Download your reports")

        col1, col2 = st.columns(2)

        with col1:

            st.markdown("### JSON Report")
            st.write(
                "Complete analysis, source intelligence and "
                "risk explanations."
            )

            st.download_button(
                "⬇ Download JSON",
                data=json_data,
                file_name="sbom_security_analysis.json",
                mime="application/json",
                use_container_width=True,
            )

        with col2:

            st.markdown("### CSV Findings")
            st.write(
                "Prioritized vulnerability records for spreadsheet analysis."
            )

            st.download_button(
                "⬇ Download CSV",
                data=csv_data,
                file_name="sbom_vulnerability_findings.csv",
                mime="text/csv",
                use_container_width=True,
            )

        st.divider()

        st.subheader("Report Summary")

        st.write(
            f"Components: **{result['sbom']['component_count']}**"
        )

        st.write(
            f"Vulnerability records: **"
            f"{result['osv_scan']['total_vulnerabilities']}**"
        )

        st.write(
            f"Prioritized records: **{len(findings)}**"
        )


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.markdown("""
<div class="footer">
    SENTINEL SBOM SECURITY INTELLIGENCE<br>
    Explainable Vulnerability Prioritization Research Prototype<br>
    Built for software supply-chain security analysis
</div>
""", unsafe_allow_html=True)
