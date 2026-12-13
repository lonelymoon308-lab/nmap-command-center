import { invoke } from "@tauri-apps/api/core";
import "./style.css";

type Project = { id: string; name: string; scope: string[] };
type ScanRecord = {
  id: string;
  projectId: string;
  target: string;
  profile: string;
  date: string;
  xml: string;
  command: string;
};
type PortResult = {
  host: string;
  port: string;
  service: string;
  version: string;
};
type ScanOutput = { xml: string; command: string };

const PROJECTS_KEY = "ncc.projects.v1";
const HISTORY_KEY = "ncc.history.v1";
const app = document.querySelector<HTMLDivElement>("#app")!;
let projects = load<Project[]>(PROJECTS_KEY, []);
let history = load<ScanRecord[]>(HISTORY_KEY, []);
let page = "overview";
let selectedProjectId = projects[0]?.id ?? "";
let latestResults: PortResult[] = [];
let latestError = "";
let running = false;

function load<T>(key: string, fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return value ? (JSON.parse(value) as T) : fallback;
  } catch {
    return fallback;
  }
}

function save(): void {
  localStorage.setItem(PROJECTS_KEY, JSON.stringify(projects));
  localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[char]!);
}

function currentProject(): Project | undefined {
  return projects.find((project) => project.id === selectedProjectId);
}

function parseResults(xml: string): PortResult[] {
  const documentXml = new DOMParser().parseFromString(xml, "application/xml");
  if (documentXml.querySelector("parsererror")) throw new Error("Nmap output could not be parsed.");
  const results: PortResult[] = [];
  documentXml.querySelectorAll("host").forEach((host) => {
    const address = host.querySelector("address")?.getAttribute("addr") ?? "unknown";
    host.querySelectorAll("port").forEach((port) => {
      if (port.querySelector("state")?.getAttribute("state") !== "open") return;
      const service = port.querySelector("service");
      results.push({
        host: address,
        port: `${port.getAttribute("portid") ?? "?"}/${port.getAttribute("protocol") ?? "tcp"}`,
        service: service?.getAttribute("name") ?? "unknown",
        version: [service?.getAttribute("product"), service?.getAttribute("version")]
          .filter(Boolean).join(" ") || "—",
      });
    });
  });
  return results;
}

function navButton(id: string, label: string, icon: string): string {
  return `<button class="nav-button ${page === id ? "active" : ""}" data-page="${id}"><span>${icon}</span>${label}</button>`;
}

function render(): void {
  const project = currentProject();
  const recent = history.filter((record) => record.projectId === project?.id).slice(0, 5);
  app.innerHTML = `
    <div class="desktop">
      <header class="titlebar">
        <div class="brand-mark">NCC</div>
        <div class="brand-title">Nmap Command Center <span>v0.1.0</span></div>
        <div class="window-buttons"><i>_</i><i>□</i><i>×</i></div>
      </header>
      <div class="menubar"><span>FILE</span><span>VIEW</span><span>TOOLS</span><span>HELP</span><span class="menu-right">READY · ${projects.length} PROJECT(S)</span></div>
      <div class="workspace">
        <aside class="sidebar">
          <div class="side-heading">WORKSPACE</div>
          <label class="project-label" for="project-select">ACTIVE PROJECT</label>
          <div class="project-select-wrap">
            <select id="project-select" ${projects.length === 0 ? "disabled" : ""}>
              ${projects.map((item) => `<option value="${escapeHtml(item.id)}" ${item.id === selectedProjectId ? "selected" : ""}>${escapeHtml(item.name)}</option>`).join("")}
            </select>
          </div>
          <button class="small-button" id="new-project">＋ NEW PROJECT</button>
          <div class="side-divider"></div>
          ${navButton("overview", "Overview", "▦")}
          ${navButton("scope", "Scope & targets", "◎")}
          ${navButton("profiles", "Scan profiles", "◉")}
          ${navButton("history", "Scan history", "▤")}
          <div class="sidebar-status"><span class="status-led"></span> SCOPE GUARD ACTIVE</div>
        </aside>
        <main class="main">
          <div class="page-heading">
            <div><div class="eyebrow">ASSESSMENT CONSOLE / ${page.toUpperCase()}</div><h1>${pageTitle()}</h1></div>
            ${page !== "scope" ? `<button class="button primary" id="quick-scan" ${!project?.scope.length || running ? "disabled" : ""}>▶ &nbsp; NEW SCAN</button>` : ""}
          </div>
          ${renderPage(project, recent)}
          <footer class="footer"><span>NCC // LOCAL WORKSPACE</span><span>Only scan systems you own or are explicitly authorized to assess.</span></footer>
        </main>
      </div>
      <div class="statusbar"><span>● SYSTEM READY</span><span>TCP CONNECT · NMAP</span><span>LOCAL DATA ONLY</span></div>
    </div>`;
  bindEvents();
}

function pageTitle(): string {
  return ({ overview: "Mission Control", scope: "Scope & Targets", profiles: "Scan Profiles", history: "Scan History" } as Record<string, string>)[page];
}

function renderPage(project: Project | undefined, recent: ScanRecord[]): string {
  if (page === "scope") return renderScope(project);
  if (page === "profiles") return renderProfiles(project);
  if (page === "history") return renderHistory(project);
  if (!project) {
    return `<section class="panel empty-state"><div class="empty-icon">▦</div><h2>Start a new assessment</h2><p>Create a project, then add the IP addresses or CIDR ranges you are authorized to scan.</p><button class="button primary" id="empty-new-project">＋ CREATE PROJECT</button></section>`;
  }
  const projectHistory = history.filter((record) => record.projectId === project.id);
  const visibleResults = latestResults;
  const scanForm = project.scope.length ? `
    <section class="panel scan-panel">
      <div class="panel-heading"><div><div class="eyebrow">NMAP RUNNER</div><h2>Start a scoped scan</h2></div><span class="badge">MANUAL START</span></div>
      <div class="scan-form">
        <label>TARGET WITHIN PROJECT SCOPE
          <input id="scan-target" value="${escapeHtml(project.scope[0])}" list="scope-options" placeholder="192.168.1.10" />
          <datalist id="scope-options">${project.scope.map((scope) => `<option value="${escapeHtml(scope)}"></option>`).join("")}</datalist>
        </label>
        <label>PROFILE
          <select id="scan-profile"><option value="quick">Quick · top 100 TCP ports</option><option value="common">Common · selected TCP ports</option><option value="custom">Custom · choose ports</option></select>
        </label>
        <label id="custom-ports-wrap" class="hidden">CUSTOM TCP PORTS
          <input id="custom-ports" value="22,80,443,8080" placeholder="22,80,443" />
        </label>
      </div>
      <div class="scan-actions">
        <label class="confirm"><input type="checkbox" id="authorized" /> I have authorization to scan this target within the project's defined scope.</label>
        <button class="button primary" id="run-scan" ${running ? "disabled" : ""}>${running ? "SCANNING…" : "▶  RUN NMAP"}</button>
      </div>
      <p class="hint">Uses TCP connect scan, moderate timing, no NSE scripts, no OS detection, and a maximum of 256 target addresses.</p>
      ${latestError ? `<div class="error-box">${escapeHtml(latestError)}</div>` : ""}
    </section>` : `
    <section class="notice-panel"><strong>PROJECT SCOPE IS EMPTY</strong><span>Add authorized IP/CIDR entries under Scope &amp; Targets before scanning.</span><button class="button" data-page="scope">OPEN SCOPE</button></section>`;
  return `
    <div class="stats-grid">
      <div class="stat-card"><span>DEFINED SCOPE</span><strong>${project.scope.length}</strong><small>IP / CIDR entries</small></div>
      <div class="stat-card"><span>SCANS THIS PROJECT</span><strong>${projectHistory.length}</strong><small>saved locally</small></div>
      <div class="stat-card"><span>OPEN PORTS · LAST RUN</span><strong>${projectHistory.length ? parseResults(projectHistory[0].xml).length : "—"}</strong><small>TCP services found</small></div>
      <div class="stat-card"><span>ENGINE</span><strong class="engine-value">NMAP</strong><small>system installation required</small></div>
    </div>
    ${scanForm}
    <section class="panel results-panel">
      <div class="panel-heading"><div><div class="eyebrow">LIVE RESULTS</div><h2>${visibleResults.length ? "Open TCP services" : "No results yet"}</h2></div>${visibleResults.length ? `<button class="small-button" id="export-results">⇩ EXPORT CSV</button>` : ""}</div>
      ${visibleResults.length ? resultTable(visibleResults) : `<div class="empty-row">Run a scan to see discovered services here.</div>`}
      ${recent.length ? `<div class="recent-line">LATEST SAVED SCAN: <button class="text-button" data-page="history">${escapeHtml(recent[0].target)} · ${new Date(recent[0].date).toLocaleString()}</button></div>` : ""}
    </section>`;
}

function renderScope(project: Project | undefined): string {
  if (!project) return `<section class="panel empty-state"><h2>Create a project first</h2><button class="button primary" id="empty-new-project">＋ CREATE PROJECT</button></section>`;
  return `
    <section class="notice-panel"><strong>ENGAGEMENT SCOPE</strong><span>Only targets contained in a listed range can be scanned from this project. Record only ranges you are authorized to assess.</span></section>
    <section class="panel">
      <div class="panel-heading"><div><div class="eyebrow">AUTHORIZED TARGETS</div><h2>${project.scope.length} scope entr${project.scope.length === 1 ? "y" : "ies"}</h2></div></div>
      <form class="scope-form" id="scope-form"><input id="scope-input" placeholder="IPv4 or CIDR, e.g. 192.168.1.0/24" aria-label="IPv4 or CIDR target" /><button class="button primary">＋ ADD TO SCOPE</button></form>
      <div class="scope-list">${project.scope.length ? project.scope.map((entry, index) => `<div class="scope-item"><span class="scope-dot"></span><code>${escapeHtml(entry)}</code><span class="scope-type">${entry.includes("/") ? "NETWORK RANGE" : "SINGLE HOST"}</span><button class="icon-button remove-scope" data-index="${index}" aria-label="Remove target">×</button></div>`).join("") : `<div class="empty-row">No targets defined. Add an authorized IPv4 address or CIDR range.</div>`}</div>
      <p class="hint">IPv4 only for now. Target ranges are capped at 256 addresses per scan; IPv6 and hostname resolution are not yet supported.</p>
    </section>`;
}

function renderProfiles(project: Project | undefined): string {
  return `
    <section class="profile-grid">
      <article class="panel profile-card"><div class="profile-icon">01</div><span class="badge">RECOMMENDED</span><h2>Quick</h2><p>Checks the 100 most common TCP ports. Good for a fast initial inventory of an in-scope host.</p><div class="profile-command">--top-ports 100 · -sT · -T3</div><button class="button" data-profile="quick" ${!project?.scope.length ? "disabled" : ""}>USE PROFILE</button></article>
      <article class="panel profile-card"><div class="profile-icon">02</div><span class="badge">FIXED PORT SET</span><h2>Common services</h2><p>Checks a curated list of frequently used TCP service ports, including SSH, HTTP, SMB and database defaults.</p><div class="profile-command">19 selected TCP ports · -T3</div><button class="button" data-profile="common" ${!project?.scope.length ? "disabled" : ""}>USE PROFILE</button></article>
      <article class="panel profile-card"><div class="profile-icon">03</div><span class="badge">USER SELECTED</span><h2>Custom ports</h2><p>Enter a comma-separated list of TCP ports. Maximum 1,000 unique ports per scan.</p><div class="profile-command">e.g. 22,80,443,8080</div><button class="button" data-profile="custom" ${!project?.scope.length ? "disabled" : ""}>USE PROFILE</button></article>
    </section>
    <section class="panel"><div class="eyebrow">SAFETY DEFAULTS</div><div class="safety-chips"><span>TCP connect only</span><span>No NSE scripts</span><span>No OS detection</span><span>Moderate timing (-T3)</span><span>Scope checked before run</span></div></section>`;
}

function renderHistory(project: Project | undefined): string {
  const records = history.filter((record) => record.projectId === project?.id);
  if (!project) return `<section class="panel empty-state"><h2>Create a project first</h2></section>`;
  return `<section class="panel"><div class="panel-heading"><div><div class="eyebrow">LOCAL RECORDS</div><h2>${records.length} saved scan${records.length === 1 ? "" : "s"}</h2></div></div>
    ${records.length ? `<div class="history-list">${records.map((record) => `<div class="history-item"><div class="history-date">${new Date(record.date).toLocaleString()}</div><div><strong>${escapeHtml(record.target)}</strong><small>${escapeHtml(record.profile)} profile · ${parseResults(record.xml).length} open port(s)</small></div><button class="small-button load-record" data-id="${record.id}">VIEW RESULTS</button></div>`).join("")}</div>` : `<div class="empty-row">Scan history is stored locally on this device.</div>`}
  </section>`;
}

function resultTable(results: PortResult[]): string {
  return `<div class="table-wrap"><table><thead><tr><th>HOST</th><th>PORT</th><th>SERVICE</th><th>VERSION</th></tr></thead><tbody>${results.map((result) => `<tr><td><code>${escapeHtml(result.host)}</code></td><td><strong>${escapeHtml(result.port)}</strong></td><td>${escapeHtml(result.service)}</td><td>${escapeHtml(result.version)}</td></tr>`).join("")}</tbody></table></div>`;
}

function addProject(): void {
  const name = window.prompt("Project name");
  if (!name?.trim()) return;
  const project = { id: crypto.randomUUID(), name: name.trim(), scope: [] };
  projects = [project, ...projects];
  selectedProjectId = project.id;
  page = "overview";
  latestResults = [];
  latestError = "";
  save();
  render();
}

function bindEvents(): void {
  app.querySelectorAll<HTMLElement>("[data-page]").forEach((button) => button.addEventListener("click", () => {
    page = button.dataset.page ?? "overview";
    render();
  }));
  app.querySelector("#new-project")?.addEventListener("click", addProject);
  app.querySelector("#empty-new-project")?.addEventListener("click", addProject);
  app.querySelector<HTMLSelectElement>("#project-select")?.addEventListener("change", (event) => {
    selectedProjectId = (event.currentTarget as HTMLSelectElement).value;
    latestResults = [];
    latestError = "";
    render();
  });
  app.querySelector("#quick-scan")?.addEventListener("click", () => {
    page = "overview";
    document.querySelector<HTMLInputElement>("#authorized")?.focus();
    render();
  });
  app.querySelector<HTMLSelectElement>("#scan-profile")?.addEventListener("change", (event) => {
    app.querySelector("#custom-ports-wrap")?.classList.toggle("hidden", (event.currentTarget as HTMLSelectElement).value !== "custom");
  });
  app.querySelector<HTMLFormElement>("#scope-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    const input = app.querySelector<HTMLInputElement>("#scope-input")!;
    const value = input.value.trim();
    if (!/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(value)) {
      window.alert("Enter an IPv4 address or CIDR range, for example 192.168.1.0/24.");
      return;
    }
    const project = currentProject();
    if (!project) return;
    if (project.scope.includes(value)) {
      window.alert("That target is already in this project's scope.");
      return;
    }
    project.scope.push(value);
    save();
    render();
  });
  app.querySelectorAll<HTMLButtonElement>(".remove-scope").forEach((button) => button.addEventListener("click", () => {
    const project = currentProject();
    if (!project) return;
    project.scope.splice(Number(button.dataset.index), 1);
    save();
    render();
  }));
  app.querySelectorAll<HTMLButtonElement>("[data-profile]").forEach((button) => button.addEventListener("click", () => {
    page = "overview";
    render();
    app.querySelector<HTMLSelectElement>("#scan-profile")!.value = button.dataset.profile!;
    app.querySelector("#custom-ports-wrap")?.classList.toggle("hidden", button.dataset.profile !== "custom");
  }));
  app.querySelector("#run-scan")?.addEventListener("click", runScan);
  app.querySelectorAll<HTMLButtonElement>(".load-record").forEach((button) => button.addEventListener("click", () => {
    const record = history.find((item) => item.id === button.dataset.id);
    if (!record) return;
    latestResults = parseResults(record.xml);
    latestError = "";
    page = "overview";
    render();
  }));
  app.querySelector("#export-results")?.addEventListener("click", exportCsv);
}

async function runScan(): Promise<void> {
  const project = currentProject();
  if (!project) return;
  const target = app.querySelector<HTMLInputElement>("#scan-target")!.value.trim();
  const profile = app.querySelector<HTMLSelectElement>("#scan-profile")!.value;
  const customPorts = app.querySelector<HTMLInputElement>("#custom-ports")?.value ?? "";
  const authorized = app.querySelector<HTMLInputElement>("#authorized")!.checked;
  latestError = "";
  if (!authorized) {
    latestError = "Confirm authorization before starting a scan.";
    render();
    return;
  }
  running = true;
  render();
  try {
    const result = await invoke<ScanOutput>("run_scan", {
      target,
      scope: project.scope,
      profile,
      customPorts,
      authorized,
    });
    latestResults = parseResults(result.xml);
    const record: ScanRecord = {
      id: crypto.randomUUID(),
      projectId: project.id,
      target,
      profile,
      date: new Date().toISOString(),
      xml: result.xml,
      command: result.command,
    };
    history.unshift(record);
    history = history.slice(0, 100);
    save();
  } catch (error) {
    latestError = String(error);
  } finally {
    running = false;
    render();
  }
}

function exportCsv(): void {
  const rows = [["Host", "Port", "Service", "Version"], ...latestResults.map((item) => [item.host, item.port, item.service, item.version])];
  const csv = rows.map((row) => row.map((field) => `"${field.replaceAll('"', '""')}"`).join(",")).join("\r\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  link.download = "nmap-results.csv";
  link.click();
  URL.revokeObjectURL(link.href);
}

render();
