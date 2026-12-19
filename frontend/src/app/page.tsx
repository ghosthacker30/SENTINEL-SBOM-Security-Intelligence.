
"use client";

import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ChangeEvent,
  type DragEvent,
} from "react";

import {
  Activity, AlertCircle, AlertTriangle, ArrowDownToLine,
  ArrowRight, ArrowUpRight, Boxes, CheckCircle2, ChevronRight,
  Clock3, CloudUpload, FileJson, FileSearch, Filter, Gauge,
  LayoutDashboard, LoaderCircle, LockKeyhole, Menu, RefreshCw,
  Search, Shield, ShieldAlert, ShieldCheck, Sparkles, X, Zap,
} from "lucide-react";

type Finding = {
  vulnerability_id?: string;
  id?: string;
  cve_id?: string;
  component?: string;
  package_name?: string;
  package?: string;
  name?: string;
  version?: string;
  priority?: string;
  severity?: string;
  cvss_score?: number | null;
  cvss?: number | null;
  epss_score?: number | null;
  epss?: number | null;
  kev?: boolean;
  in_kev?: boolean;
  is_kev?: boolean;
  summary?: string;
  description?: string;
  fixed_versions?: string[];
  aliases?: string[];
  osv_ids?: string[];
  osv_advisory_count?: number;
  references?: string[];
  [key: string]: unknown;
};

type Component = {
  name?: string;
  package_name?: string;
  version?: string;
  ecosystem?: string;
  purl?: string;
  vulnerabilities?: number;
  vulnerability_count?: number;
  [key: string]: unknown;
};

type ScanSummary = {
  components_total?: number;
  components_scanned?: number;
  components_skipped?: number;
  components_with_errors?: number;
  total_vulnerabilities?: number;
  raw_osv_advisory_records?: number;
  unique_vulnerability_findings?: number;
  assessed_vulnerabilities?: number;
  unassessed_vulnerabilities?: number;
  priority_counts?: Record<string, number>;
  [key: string]: unknown;
};

type ScanResult = {
  status?: string;
  message?: string;
  scan_id?: string;
  scan_summary?: ScanSummary;
  summary?: ScanSummary;
  prioritized_findings?: Finding[];
  findings?: Finding[];
  components?: Component[];
  [key: string]: unknown;
};

const API_URL = (
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000"
).replace(/\/$/, "");

const num = (v: unknown) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};

const fmt = (v: unknown) => num(v).toLocaleString("en-IN");

const findingId = (f: Finding) =>
  String(f.vulnerability_id || f.cve_id || f.id || "Unknown advisory");

const componentName = (f: Finding) =>
  String(f.component || f.package_name || f.package || f.name || "Unknown component");

const priority = (f: Finding) => {
  const value = String(f.priority || f.severity || "Unassessed");
  return value.charAt(0).toUpperCase() + value.slice(1).toLowerCase();
};

const cvss = (f: Finding): number | null => {
  const v = f.cvss_score ?? f.cvss;
  return v === null || v === undefined ? null : num(v);
};

const epss = (f: Finding): number | null => {
  const v = f.epss_score ?? f.epss;
  return v === null || v === undefined ? null : num(v);
};

const kev = (f: Finding) =>
  f.kev === true || f.in_kev === true || f.is_kev === true;

function Badge({ value }: { value: string }) {
  return (
    <span className={`severity-badge ${value.toLowerCase()}`}>
      <span className="severity-dot" />
      {value}
    </span>
  );
}

function Empty({ title, message }: { title: string; message: string }) {
  return (
    <div className="empty-state">
      <div className="empty-icon"><FileSearch size={24} /></div>
      <h3>{title}</h3>
      <p>{message}</p>
    </div>
  );
}

function FindingDetails({
  finding,
  onClose,
}: {
  finding: Finding;
  onClose: () => void;
}) {
  const score = cvss(finding);
  const probability = epss(finding);
  const refs = Array.isArray(finding.references) ? finding.references : [];
  const aliases = Array.isArray(finding.aliases) ? finding.aliases : [];
  const osvIds = Array.isArray(finding.osv_ids) ? finding.osv_ids : [];
  const fixes = Array.isArray(finding.fixed_versions) ? finding.fixed_versions : [];

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <article
        className="detail-modal"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="modal-heading">
          <div>
            <span className="eyebrow">VULNERABILITY INTELLIGENCE</span>
            <h2>{findingId(finding)}</h2>
            <p>{componentName(finding)} {finding.version ? `· ${finding.version}` : ""}</p>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close details">
            <X size={18} />
          </button>
        </div>

        <div className="detail-badges">
          <Badge value={priority(finding)} />
          <span className={kev(finding) ? "kev-yes" : "kev-no"}>
            {kev(finding) ? "Listed in KEV" : "Not listed in KEV"}
          </span>
        </div>

        <div className="detail-score-grid">
          <div><span>CVSS</span><strong>{score === null ? "N/A" : score.toFixed(1)}</strong></div>
          <div><span>EPSS</span><strong>{probability === null ? "N/A" : `${(probability <= 1 ? probability * 100 : probability).toFixed(2)}%`}</strong></div>
          <div><span>OSV records</span><strong>{fmt(finding.osv_advisory_count)}</strong></div>
        </div>

        <section className="detail-section">
          <h3>Description</h3>
          <p>{finding.description || finding.summary || "No description was supplied by the scan response."}</p>
        </section>

        <section className="detail-section">
          <h3>Fixed versions</h3>
          <p>{fixes.length ? fixes.join(", ") : "No fixed version information returned."}</p>
        </section>

        <section className="detail-section">
          <h3>Identifiers</h3>
          <p>{[...aliases, ...osvIds].length ? [...aliases, ...osvIds].join(" · ") : "No additional identifiers returned."}</p>
        </section>

        <section className="detail-section">
          <h3>References</h3>
          {refs.length ? refs.map((url, i) => (
            <a key={`${url}-${i}`} href={url} target="_blank" rel="noreferrer">
              {url}
            </a>
          )) : <p>No references returned by the scanner.</p>}
        </section>
      </article>
    </div>
  );
}

export default function Home() {
  const [screen, setScreen] = useState<"welcome" | "console">("welcome");
  const [tab, setTab] = useState("Overview");
  const [apiOnline, setApiOnline] = useState(false);
  const [loading, setLoading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("All");
  const [sortOrder, setSortOrder] = useState("priority");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState("");

  const summary = result?.scan_summary || result?.summary || {};
  const findings = result?.prioritized_findings || result?.findings || [];
  const components = result?.components || [];
  const counts = summary.priority_counts || {};

  const critical = num(counts.Critical);
  const high = num(counts.High);
  const medium = num(counts.Medium);
  const low = num(counts.Low);
  const total = critical + high + medium + low;

  const filtered = useMemo(() => {
    const rows = findings.filter((f) => {
      const searchable = [
        findingId(f), componentName(f), f.summary, f.description,
      ].join(" ").toLowerCase();

      return searchable.includes(search.toLowerCase()) &&
        (severity === "All" || priority(f) === severity);
    });

    if (sortOrder === "cvss-high") {
      rows.sort((a, b) => (cvss(b) ?? -1) - (cvss(a) ?? -1));
    } else if (sortOrder === "cvss-low") {
      rows.sort((a, b) => (cvss(a) ?? 999) - (cvss(b) ?? 999));
    } else {
      const rank: Record<string, number> = {
        Critical: 4, High: 3, Medium: 2, Low: 1,
      };
      rows.sort((a, b) => (rank[priority(b)] || 0) - (rank[priority(a)] || 0));
    }
    return rows;
  }, [findings, search, severity, sortOrder]);

  const checkHealth = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/api/health`, { cache: "no-store" });
      setApiOnline(response.ok);
    } catch {
      setApiOnline(false);
    }
  }, []);

  useEffect(() => {
    void checkHealth();
    const timer = window.setInterval(() => void checkHealth(), 15000);
    return () => window.clearInterval(timer);
  }, [checkHealth]);

  const runScan = async (file: File) => {
    if (!file.name.toLowerCase().endsWith(".json")) {
      setError("Please select a CycloneDX JSON SBOM file.");
      return;
    }

    setLoading(true);
    setError("");
    try {
      const body = new FormData();
      body.append("file", file);

      const response = await fetch(`${API_URL}/api/scan`, {
        method: "POST",
        body,
      });

      const data = await response.json() as ScanResult;
      if (!response.ok) {
        throw new Error(data.message || `Scan failed: HTTP ${response.status}`);
      }

      setResult(data);
      setLastUpdated(new Date().toLocaleString());
      setTab("Overview");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to complete scan.");
    } finally {
      setLoading(false);
      void checkHealth();
    }
  };

  const fileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) void runScan(file);
    event.target.value = "";
  };

  const fileDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) void runScan(file);
  };

  const exportReport = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify({
      exported_at: new Date().toISOString(),
      scan_summary: summary,
      prioritized_findings: findings,
    }, null, 2)], { type: "application/json" });

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-security-report.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const nav = [
    { label: "Overview", icon: LayoutDashboard },
    { label: "SBOM Scanner", icon: FileSearch },
    { label: "Vulnerabilities", icon: ShieldAlert },
    { label: "Components", icon: Boxes },
    { label: "Intelligence", icon: Sparkles },
  ];

  const navigate = (label: string) => {
    setTab(label);
    setMobileMenu(false);
    setError("");
  };

  if (screen === "welcome") {
    return (
      <main className="welcome-shell">
        <nav className="welcome-nav">
          <div className="brand">
            <div className="brand-mark"><ShieldCheck size={23} /></div>
            <div>
              <div className="brand-name">SENTINEL</div>
              <div className="brand-caption">SBOM SECURITY INTELLIGENCE</div>
            </div>
          </div>
          <div className="welcome-nav-right">
            <span className="welcome-status">
              <i className={apiOnline ? "online" : ""} />
              {apiOnline ? "SYSTEM AVAILABLE" : "SYSTEM STANDBY"}
            </span>
            <button className="welcome-enter" onClick={() => setScreen("console")}>
              Open console <ArrowUpRight size={16} />
            </button>
          </div>
        </nav>

        <section className="hero">
          <div className="hero-copy">
            <div className="hero-kicker">
              <span /> SOFTWARE SUPPLY CHAIN DEFENCE
            </div>
            <h1>See the risk.<br /><span>Prioritize the threat.</span></h1>
            <p>
              Understand the vulnerabilities inside your software.
              SENTINEL combines vulnerability intelligence signals into
              explainable, actionable security priorities.
            </p>
            <div className="hero-actions">
              <button className="hero-primary" onClick={() => {
                setScreen("console");
                setTab("SBOM Scanner");
              }}>
                <Shield size={17} /> Start an SBOM analysis <ArrowRight size={16} />
              </button>
              <button className="hero-secondary" onClick={() => setScreen("console")}>
                Explore console
              </button>
            </div>
            <div className="hero-footnote">
              <LockKeyhole size={14} />
              Designed for transparent software composition risk analysis.
            </div>
          </div>

          <div className="hero-visual">
            <div className="visual-orbit orbit-one" />
            <div className="visual-orbit orbit-two" />
            <div className="visual-core">
              <ShieldCheck size={68} strokeWidth={1.1} />
              <span>SENTINEL</span>
              <small>SECURITY INTELLIGENCE</small>
            </div>
            <div className="visual-label label-top">
              <Activity size={15} /> LIVE INTELLIGENCE
            </div>
            <div className="visual-label label-bottom">
              <LockKeyhole size={15} /> EXPLAINABLE RISK
            </div>
          </div>
        </section>

        <section className="welcome-features">
          <div className="feature-heading">
            <span>THE PLATFORM</span>
            <h2>Security context. Without the noise.</h2>
          </div>
          <div className="feature-grid">
            <article><FileSearch /><h3>SBOM analysis</h3><p>Upload a supported CycloneDX JSON inventory and inspect its discovered dependencies.</p></article>
            <article><ShieldAlert /><h3>Vulnerability intelligence</h3><p>Review available CVSS, EPSS and known-exploited vulnerability signals.</p></article>
            <article><Gauge /><h3>Explainable prioritization</h3><p>Understand how the configured heuristic model ranks findings.</p></article>
          </div>
        </section>

        <footer className="welcome-footer">
          <span>SENTINEL / SECURITY INTELLIGENCE</span>
          <span>Software supply chain risk analysis</span>
        </footer>
      </main>
    );
  }

  return (
    <main className="app-shell">
      {mobileMenu && <button className="mobile-overlay" onClick={() => setMobileMenu(false)} aria-label="Close menu" />}

      <aside className={`sidebar ${mobileMenu ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={23} /></div>
          <div><div className="brand-name">SENTINEL</div><div className="brand-caption">SECURITY INTELLIGENCE</div></div>
          <button className="mobile-close" onClick={() => setMobileMenu(false)} aria-label="Close menu"><X size={18} /></button>
        </div>

        <div className="workspace-label">COMMAND CENTER</div>
        <nav className="side-nav">
          {nav.map(({ label, icon: Icon }) => (
            <button key={label} className={`nav-item ${tab === label ? "active" : ""}`} onClick={() => navigate(label)}>
              <Icon size={18} /><span>{label}</span>
              {label === "Vulnerabilities" && findings.length > 0 && <span className="nav-count">{findings.length}</span>}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-status">
            <div className="status-heading"><i className={apiOnline ? "online" : ""} /> API STATUS</div>
            <div className="status-value">{apiOnline ? "Connected" : "Unavailable"}</div>
            <div className="status-url">{API_URL}</div>
          </div>
          <button className="nav-item" onClick={() => setScreen("welcome")}>
            <Shield size={18} /><span>Back to welcome</span>
          </button>
          <div className="profile">
            <div className="profile-avatar">S</div>
            <div className="profile-info"><div className="profile-name">Security Analyst</div><div className="profile-role">SENTINEL Workspace</div></div>
          </div>
        </div>
      </aside>

      <section className="main-panel">
        <header className="topbar">
          <div className="topbar-left">
            <button className="mobile-menu-button" onClick={() => setMobileMenu(true)} aria-label="Open navigation"><Menu size={20} /></button>
            <div className="breadcrumb"><span>Workspace</span><ChevronRight size={14} /><strong>{tab}</strong></div>
          </div>
          <div className="topbar-actions">
            <span className="topbar-date"><Clock3 size={14} />{lastUpdated || "No scan performed"}</span>
            <button className="icon-button" title="Refresh backend status" onClick={() => void checkHealth()}><RefreshCw size={16} /></button>
            <div className="topbar-avatar">S</div>
          </div>
        </header>

        <div className="page-content">
          {error && <div className="alert alert-error"><AlertCircle size={17} /><span>{error}</span><button onClick={() => setError("")}><X size={15} /></button></div>}

          {tab === "Overview" && (
            <>
              <div className="page-heading">
                <div><span className="eyebrow">SECURITY OPERATIONS / OVERVIEW</span><h1>Command center</h1><p className="page-subtitle">Your software supply chain risk, in one place.</p></div>
                <button className="primary-button" onClick={() => navigate("SBOM Scanner")}><CloudUpload size={16} /> New analysis <ArrowUpRight size={15} /></button>
              </div>

              <div className="connection-banner">
                <span><i className={apiOnline ? "online" : ""} /> {apiOnline ? "SENTINEL API connected" : "SENTINEL API unavailable"}</span>
                <button className="text-button" onClick={() => void checkHealth()}><RefreshCw size={14} /> Refresh status</button>
              </div>

              <div className="section-heading"><div><h2>Analysis overview</h2><p>Results from your most recent SBOM scan.</p></div><span className="section-tag">LIVE SCAN DATA</span></div>

              <div className="metrics-grid">
                <Metric label="Components scanned" value={fmt(summary.components_scanned)} detail={`${fmt(summary.components_skipped)} skipped`} icon={<Boxes />} />
                <Metric label="Unique findings" value={fmt(summary.unique_vulnerability_findings ?? findings.length)} detail={`${fmt(summary.raw_osv_advisory_records)} raw advisory records`} icon={<ShieldAlert />} />
                <Metric label="Critical + high" value={fmt(critical + high)} detail={`${fmt(critical)} critical / ${fmt(high)} high`} icon={<AlertTriangle />} />
                <Metric label="Assessed findings" value={fmt(summary.assessed_vulnerabilities)} detail={`${fmt(summary.unassessed_vulnerabilities)} unassessed`} icon={<Gauge />} />
              </div>

              <div className="dashboard-grid">
                <article className="panel risk-panel">
                  <div className="panel-header"><div><h3>Risk distribution</h3><p>Findings grouped by configured priority.</p></div><Activity size={18} /></div>
                  <div className="risk-content">
                    <div className="donut-chart" style={{ background: total ? `conic-gradient(#dedede 0% ${critical / total * 100}%, #929292 ${critical / total * 100}% ${(critical + high) / total * 100}%, #626262 ${(critical + high) / total * 100}% ${(critical + high + medium) / total * 100}%, #343434 ${(critical + high + medium) / total * 100}% 100%)` : "#292929" }}>
                      <div className="donut-inner"><strong>{fmt(findings.length)}</strong><span>FINDINGS</span></div>
                    </div>
                    <div className="risk-legend">
                      {[["Critical", critical], ["High", high], ["Medium", medium], ["Low", low]].map(([name, value]) => (
                        <div className="legend-row" key={String(name)}><span>{name}</span><strong>{fmt(value)}</strong><span>{total ? `${Math.round(Number(value) / total * 100)}%` : "0%"}</span></div>
                      ))}
                    </div>
                  </div>
                </article>
                <article className="panel posture-panel">
                  <div className="panel-header"><div><h3>Assessment coverage</h3><p>Findings with assessment data.</p></div><ShieldCheck size={19} /></div>
                  <div className="coverage-number">
                    {num(summary.assessed_vulnerabilities) + num(summary.unassessed_vulnerabilities) > 0
                      ? `${Math.round(num(summary.assessed_vulnerabilities) / (num(summary.assessed_vulnerabilities) + num(summary.unassessed_vulnerabilities)) * 100)}%`
                      : "—"}
                  </div>
                  <div className="coverage-track"><div className="coverage-fill" style={{ width: `${num(summary.assessed_vulnerabilities) + num(summary.unassessed_vulnerabilities) ? num(summary.assessed_vulnerabilities) / (num(summary.assessed_vulnerabilities) + num(summary.unassessed_vulnerabilities)) * 100 : 0}%` }} /></div>
                  <p className="coverage-note"><LockKeyhole size={14} /> Missing intelligence is not treated as zero.</p>
                </article>
              </div>

              <div className="section-heading"><div><h2>Priority findings</h2><p>Highest priority results from the latest scan.</p></div><button className="secondary-button" onClick={() => navigate("Vulnerabilities")}>All findings <ArrowRight size={15} /></button></div>
              <FindingsTable rows={findings.slice(0, 6)} onSelect={setSelected} />
              {!result && <Empty title="Awaiting your first analysis" message="Upload a CycloneDX JSON SBOM to populate your security overview." />}
            </>
          )}

          {tab === "SBOM Scanner" && (
            <>
              <div className="page-heading"><div><span className="eyebrow">SOFTWARE COMPOSITION ANALYSIS</span><h1>SBOM scanner</h1><p className="page-subtitle">Submit a CycloneDX JSON inventory for vulnerability analysis.</p></div></div>
              <div className="scanner-layout">
                <article className="panel upload-panel">
                  <div className="upload-heading"><CloudUpload size={29} /><h2>Upload your SBOM</h2><p>Drag and drop your file or browse your device.</p></div>
                  <div className={`drop-zone ${dragging ? "dragging" : ""}`} onDrop={fileDrop} onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)}>
                    {loading ? <><LoaderCircle className="loading-spinner" size={38} /><h3>Analysis in progress</h3><p>Retrieving vulnerability intelligence. Please wait.</p></> : <><FileJson size={35} /><h3>Drop CycloneDX JSON here</h3><p>Supported input: .json</p><label className="primary-button file-select">Browse files<input type="file" accept=".json,application/json" onChange={fileChange} hidden /></label></>}
                  </div>
                  <p className="upload-security"><LockKeyhole size={15} /> Only upload SBOM files you are authorized to analyze.</p>
                  {result && <div className="last-scan"><CheckCircle2 size={16} /> Last scan completed: {lastUpdated}</div>}
                </article>
                <article className="panel scanner-info">
                  <h3>Analysis pipeline</h3>
                  {[
                    ["01", "SBOM parsing", "Extract package names, versions and identifiers."],
                    ["02", "Vulnerability lookup", "Retrieve matching advisory information."],
                    ["03", "Signal enrichment", "Use available CVSS, EPSS and KEV intelligence."],
                    ["04", "Risk prioritization", "Calculate explainable priority levels."],
                  ].map(([n, title, desc]) => <div className="pipeline-step" key={n}><span>{n}</span><div><strong>{title}</strong><p>{desc}</p></div></div>)}
                </article>
              </div>
            </>
          )}

          {tab === "Vulnerabilities" && (
            <>
              <div className="page-heading"><div><span className="eyebrow">VULNERABILITY INTELLIGENCE</span><h1>Findings explorer</h1><p className="page-subtitle">Search, filter, sort and inspect returned findings.</p></div><button className="secondary-button" onClick={exportReport} disabled={!result}><ArrowDownToLine size={16} /> Export JSON</button></div>
              <div className="filter-toolbar">
                <div className="search-box"><Search size={16} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search CVE, package or description..." /><button onClick={() => setSearch("")} aria-label="Clear search"><X size={14} /></button></div>
                <div className="filter-select"><Filter size={15} /><select value={severity} onChange={(e) => setSeverity(e.target.value)}><option>All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Unassessed</option></select></div>
                <div className="filter-select"><select value={sortOrder} onChange={(e) => setSortOrder(e.target.value)}><option value="priority">Priority first</option><option value="cvss-high">CVSS: high to low</option><option value="cvss-low">CVSS: low to high</option></select></div>
              </div>
              <p className="results-caption">Showing {fmt(filtered.length)} of {fmt(findings.length)} findings</p>
              <FindingsTable rows={filtered} onSelect={setSelected} />
            </>
          )}

          {tab === "Components" && (
            <>
              <div className="page-heading"><div><span className="eyebrow">SOFTWARE INVENTORY</span><h1>Component inventory</h1><p className="page-subtitle">Packages returned by your latest SBOM analysis.</p></div></div>
              <div className="metrics-grid compact-metrics">
                <Metric label="Total components" value={fmt(summary.components_total ?? components.length)} detail="From uploaded SBOM" icon={<Boxes />} />
                <Metric label="Scanned" value={fmt(summary.components_scanned)} detail="Processed components" icon={<CheckCircle2 />} />
                <Metric label="Skipped" value={fmt(summary.components_skipped)} detail="Not processed" icon={<AlertCircle />} />
              </div>
              <article className="panel table-panel">
                <div className="panel-header"><div><h3>Discovered packages</h3><p>Component information returned by the backend.</p></div></div>
                {components.length ? <div className="table-scroll"><table><thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Vulnerabilities</th></tr></thead><tbody>{components.map((c, i) => <tr key={`${c.name || c.package_name}-${i}`}><td>{c.name || c.package_name || "Unknown"}</td><td>{c.version || "—"}</td><td>{c.ecosystem || "—"}</td><td>{fmt(c.vulnerabilities ?? c.vulnerability_count)}</td></tr>)}</tbody></table></div> : <Empty title="No component inventory" message="The current scan response contains no component list. The summary may still report the number of scanned components." />}
              </article>
            </>
          )}

          {tab === "Intelligence" && (
            <>
              <div className="page-heading"><div><span className="eyebrow">EXPLAINABLE SECURITY MODEL</span><h1>Intelligence & methodology</h1><p className="page-subtitle">Understand the data signals and prioritization approach.</p></div></div>
              <div className="intelligence-grid">
                <article className="intelligence-card"><Gauge /><h3>CVSS</h3><p>Technical severity information from available vulnerability records.</p><span>NVD / OSV</span></article>
                <article className="intelligence-card"><Activity /><h3>EPSS</h3><p>Estimates the probability of exploitation activity over the next 30 days.</p><span>FIRST EPSS</span></article>
                <article className="intelligence-card"><AlertTriangle /><h3>CISA KEV</h3><p>Identifies vulnerabilities included in the Known Exploited Vulnerabilities catalog.</p><span>CISA</span></article>
              </div>
              <article className="panel methodology-panel">
                <h3>Configured prioritization weights</h3>
                {[["CVSS", 40], ["EPSS", 35], ["CISA KEV", 25]].map(([label, weight]) => <div className="weight-row" key={String(label)}><div><span>{label}</span><strong>{weight}%</strong></div><div className="weight-track"><div style={{ width: `${weight}%` }} /></div></div>)}
                <p className="methodology-warning"><AlertCircle size={16} /> These are initial research heuristics, not a statistically validated prediction model. Missing signals are not treated as zero; available signals are renormalized.</p>
              </article>
              <article className="panel methodology-panel">
                <h3>Priority thresholds</h3>
                <div className="threshold-grid">{[["Critical", "80–100"], ["High", "60–79"], ["Medium", "40–59"], ["Low", "0–39"]].map(([name, range]) => <div key={name}><Badge value={name} /><strong>{range}</strong></div>)}</div>
              </article>
            </>
          )}

          <footer className="footer"><span>SENTINEL / SBOM SECURITY INTELLIGENCE</span><span>Explainable software supply chain risk analysis.</span></footer>
        </div>
      </section>

      {selected && <FindingDetails finding={selected} onClose={() => setSelected(null)} />}
    </main>
  );
}

function Metric({ label, value, detail, icon }: {
  label: string; value: string; detail: string; icon: React.ReactNode;
}) {
  return <article className="metric-card"><div className="metric-top"><span>{label}</span>{icon}</div><strong className="metric-value">{value}</strong><span className="metric-detail">{detail}</span></article>;
}

function FindingsTable({ rows, onSelect }: {
  rows: Finding[]; onSelect: (finding: Finding) => void;
}) {
  if (!rows.length) return <Empty title="No findings to display" message="Run an SBOM scan or adjust your search and filters." />;

  return (
    <div className="panel table-panel">
      <div className="table-scroll">
        <table>
          <thead><tr><th>Vulnerability</th><th>Component</th><th>Priority</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Details</th></tr></thead>
          <tbody>{rows.map((f, i) => (
            <tr key={`${findingId(f)}-${i}`}>
              <td><strong>{findingId(f)}</strong><span className="table-description">{f.summary || f.description || "No description available"}</span></td>
              <td>{componentName(f)}<span className="table-description">{f.version ? `v${f.version}` : ""}</span></td>
              <td><Badge value={priority(f)} /></td>
              <td>{cvss(f) === null ? "N/A" : cvss(f)!.toFixed(1)}</td>
              <td>{epss(f) === null ? "N/A" : `${(epss(f)! <= 1 ? epss(f)! * 100 : epss(f)!).toFixed(2)}%`}</td>
              <td>{kev(f) ? <span className="kev-yes">Listed</span> : <span className="kev-no">No</span>}</td>
              <td><button className="details-button" onClick={() => onSelect(f)}>Inspect <ArrowUpRight size={13} /></button></td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  );
}
