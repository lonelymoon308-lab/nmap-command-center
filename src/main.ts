import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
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
type ScanCompleteEvent = { scanId: string; output: ScanOutput };
type ScanErrorEvent = { scanId: string; error: string };
type ScanProgressEvent = { scanId: string; message: string };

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
let activeScanId: string | null = null;
let scanProgress = "Preparing scan";
let scanUnlisteners: UnlistenFn[] = [];
let resultQuery = "";
let openMenu = "";
let dialog: "project" | "clear-history" | "about" | null = null;
let noticeMessage = "";

function load<T>(key: string, fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return value ? (JSON.parse(value) as T) : fallback;
  } catch {
    return fallback;
  }
}

function isAllowedScopeEntry(value: string): boolean {
  const parts = value.split("/");
  if (parts.length > 2) return false;
  const [ipText, prefixText] = parts;
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ipText)) return false;
  if (prefixText !== undefined && !/^\d{1,2}$/.test(prefixText)) return false;
  const octets = ipText.split(".").map(Number);
  if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return false;
  }
  const prefix = prefixText === undefined ? 32 : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const address = octets.reduce((value, octet) => value * 256 + octet, 0);
  const size = 2 ** (32 - prefix);
  const start = Math.floor(address / size) * size;
  const end = start + size - 1;
  if (size > 4096) return false;
  const networks: [number, number][] = [
    [0x0a000000, 0x0affffff],
    [0xac100000, 0xac1fffff],
    [0xc0a80000, 0xc0a8ffff],
    [0x7f000000, 0x7fffffff],
  ];
  return networks.some(([low, high]) => start >= low && end <= high);
}

function save(): void {
  try {
    localStorage.setItem(PROJECTS_KEY, JSON.stringify(projects));
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  } catch (error) {
    noticeMessage = `Could not save local project data: ${String(error)}`;
  }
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
        <div class="brand-title">Nmap Command Center <span>v0.1.2</span></div>
      </header>
      <nav class="menubar" aria-label="Application menu">
        ${menuButton("file", "File", [["new-project", "New project", "Ctrl+N"], ["export-project", "Export project…", ""], ["import-project", "Import project…", ""]])}
        ${menuButton("view", "View", [["view-overview", "Mission control", ""], ["view-scope", "Scope & targets", ""], ["view-profiles", "Scan profiles", ""], ["view-history", "Scan history", ""], ["view-reports", "Reports", ""]])}
        ${menuButton("tools", "Tools", [["new-scan", "New scan", "Ctrl+Enter"], ["clear-history", "Clear project history…", ""]])}
        ${menuButton("help", "Help", [["about", "About Nmap Command Center", ""]])}
        <span class="menu-right">${running ? "SCAN IN PROGRESS" : "READY"} · ${projects.length} PROJECT(S)</span>
      </nav>
      <input id="import-file" class="hidden" type="file" accept="application/json,.json" />
      ${noticeMessage ? `<div class="notice-toast" role="status">${escapeHtml(noticeMessage)}<button id="dismiss-notice" aria-label="Dismiss notification">×</button></div>` : ""}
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
          ${navButton("reports", "Reports", "▧")}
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
      <div class="statusbar"><span>${running ? "● SCAN RUNNING" : "● SYSTEM READY"}</span><span>TCP CONNECT · PRIVATE SCOPE</span><span>LOCAL DATA ONLY</span></div>
    </div>`;
  if (dialog) app.insertAdjacentHTML("beforeend", renderDialog());
  bindEvents();
  app.querySelector("#dismiss-notice")?.addEventListener("click", () => {
    noticeMessage = "";
    render();
  });
}

function menuButton(menu: string, label: string, actions: [string, string, string][]): string {
  const opened = openMenu === menu;
  return `<div class="menu-wrap">
    <button class="menu-trigger ${opened ? "menu-open" : ""}" data-menu="${menu}" aria-haspopup="true" aria-expanded="${opened}">${label}</button>
    ${opened ? `<div class="menu-popup" role="menu">${actions.map(([action, text, shortcut]) => `<button role="menuitem" class="menu-item" data-action="${action}"><span>${text}</span>${shortcut ? `<kbd>${shortcut}</kbd>` : ""}</button>`).join("")}</div>` : ""}
  </div>`;
}

function renderDialog(): string {
  if (dialog === "project") {
    return `<div class="dialog-backdrop" data-dismiss-dialog>
      <section class="dialog" role="dialog" aria-modal="true" aria-labelledby="dialog-title">
        <div class="dialog-title"><span>NEW ASSESSMENT</span><button class="dialog-close" data-dismiss-dialog aria-label="Close dialog">×</button></div>
        <form id="project-form">
          <div class="dialog-body"><div class="dialog-icon">＋</div><h2 id="dialog-title">Create a project</h2><p>Give this assessment a clear name. You can define its authorized targets next.</p>
            <label for="project-name">PROJECT NAME</label><input id="project-name" name="name" maxlength="64" required autofocus placeholder="e.g. Internal network review" />
          </div>
          <div class="dialog-actions"><button type="button" class="button" data-dismiss-dialog>Cancel</button><button type="submit" class="button primary">CREATE PROJECT</button></div>
        </form>
      </section>
    </div>`;
  }
  if (dialog === "clear-history") {
    return `<div class="dialog-backdrop" data-dismiss-dialog><section class="dialog" role="dialog" aria-modal="true" aria-labelledby="dialog-title">
      <div class="dialog-title"><span>CONFIRM ACTION</span><button class="dialog-close" data-dismiss-dialog aria-label="Close dialog">×</button></div>
      <div class="dialog-body"><h2 id="dialog-title">Clear this project's scan history?</h2><p>This removes saved scan records for the selected project from this device. This cannot be undone.</p></div>
      <div class="dialog-actions"><button class="button" data-dismiss-dialog>Cancel</button><button class="button danger" id="confirm-clear-history">CLEAR HISTORY</button></div>
    </section></div>`;
  }
  return `<div class="dialog-backdrop" data-dismiss-dialog><section class="dialog" role="dialog" aria-modal="true" aria-labelledby="dialog-title">
    <div class="dialog-title"><span>ABOUT</span><button class="dialog-close" data-dismiss-dialog aria-label="Close dialog">×</button></div>
    <div class="dialog-body"><div class="dialog-icon">NCC</div><h2 id="dialog-title">Nmap Command Center</h2><p>Version 0.1.2 · A local desktop interface for organizing authorized Nmap assessments.</p><p>Scans are restricted to the project's explicitly defined private IPv4 scope.</p></div>
    <div class="dialog-actions"><button class="button primary" data-dismiss-dialog>OK</button></div>
  </section></div>`;
}

function pageTitle(): string {
  return ({ overview: "Mission Control", scope: "Scope & Targets", profiles: "Scan Profiles", history: "Scan History", reports: "Reports & Exports" } as Record<string, string>)[page] ?? "Mission Control";
}

function renderPage(project: Project | undefined, recent: ScanRecord[]): string {
  if (page === "scope") return renderScope(project);
  if (page === "profiles") return renderProfiles(project);
  if (page === "history") return renderHistory(project);
  if (page === "reports") return renderReports(project);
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
        <label>SCAN CATEGORY
          <select id="scan-profile"><option value="quick">Quick inventory · top 100</option><option value="common">Common services · curated</option><option value="web">Web services · curated</option><option value="top1000">Extended inventory · top 1,000</option><option value="custom">Custom TCP ports · max 1,000</option></select>
        </label>
        <label id="custom-ports-wrap" class="hidden">CUSTOM TCP PORTS
          <input id="custom-ports" value="22,80,443,8080" placeholder="22,80,443" />
        </label>
      </div>
      <div class="scan-actions">
        <label class="confirm"><input type="checkbox" id="authorized" /> I have authorization to scan this target within the project's defined scope.</label>
        <button class="button primary" id="run-scan" ${running ? "disabled" : ""}>${running ? "SCANNING…" : "▶  RUN NMAP"}</button>
      </div>
      <p class="hint">TCP connect + light service detection · moderate timing · no NSE scripts or OS detection · up to 256 private IPv4 targets.</p>
      ${running ? `<div class="progress-row"><span class="status-led"></span><span>${escapeHtml(scanProgress)}</span><button class="button danger" id="cancel-scan">■ CANCEL SCAN</button></div>` : ""}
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
      <div class="panel-heading"><div><div class="eyebrow">DISCOVERED SERVICES</div><h2>${visibleResults.length ? "Open TCP services" : "No results yet"}</h2></div>${visibleResults.length ? `<div class="export-actions"><button class="small-button" id="export-results">CSV</button><button class="small-button" id="export-json">JSON</button><button class="small-button" id="export-html">HTML</button></div>` : ""}</div>
      ${visibleResults.length ? `<div class="results-toolbar"><input id="result-search" type="search" value="${escapeHtml(resultQuery)}" placeholder="Filter by host, port, service…" aria-label="Filter results" /><span>${visibleResults.length} OPEN PORT(S)</span></div>${resultTable(visibleResults)}` : `<div class="empty-row">Run a scan to see discovered services here.</div>`}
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
      <p class="hint">Only private/loopback IPv4. Scope entries are capped at 4,096 addresses; each scan is capped at 256. Public and hostname targets are not accepted.</p>
    </section>`;
}

function renderProfiles(project: Project | undefined): string {
  return `
    <section class="profile-grid">
      <article class="panel profile-card"><div class="profile-icon">01</div><span class="badge">FAST INVENTORY</span><h2>Quick inventory</h2><p>Checks Nmap's top 100 ports and performs light service identification. Best for a first look at a scoped asset.</p><div class="profile-command">--top-ports 100 · -sT · -sV --version-light</div><button class="button" data-profile="quick" ${!project?.scope.length || running ? "disabled" : ""}>USE PROFILE</button></article>
      <article class="panel profile-card"><div class="profile-icon">02</div><span class="badge">SERVICE GROUP</span><h2>Common services</h2><p>Checks a curated TCP set covering SSH, DNS, HTTP(S), file sharing, remote access and common databases.</p><div class="profile-command">19 selected TCP ports · -T3</div><button class="button" data-profile="common" ${!project?.scope.length || running ? "disabled" : ""}>USE PROFILE</button></article>
      <article class="panel profile-card"><div class="profile-icon">03</div><span class="badge">APPLICATION GROUP</span><h2>Web services</h2><p>Checks common HTTP and TLS service ports for web application inventory in the authorized scope.</p><div class="profile-command">10 selected TCP ports · -T3</div><button class="button" data-profile="web" ${!project?.scope.length || running ? "disabled" : ""}>USE PROFILE</button></article>
      <article class="panel profile-card"><div class="profile-icon">04</div><span class="badge">WIDER COVERAGE</span><h2>Extended inventory</h2><p>Checks the top 1,000 TCP ports. Takes longer; use on small, explicitly scoped target ranges.</p><div class="profile-command">--top-ports 1000 · max 256 hosts</div><button class="button" data-profile="top1000" ${!project?.scope.length || running ? "disabled" : ""}>USE PROFILE</button></article>
      <article class="panel profile-card"><div class="profile-icon">05</div><span class="badge">CUSTOM RANGE</span><h2>Custom TCP ports</h2><p>Enter ports or ranges such as <code>22,80,443,8000-8010</code>. Limited to 1,000 unique ports.</p><div class="profile-command">Comma list / ranges · TCP only</div><button class="button" data-profile="custom" ${!project?.scope.length || running ? "disabled" : ""}>USE PROFILE</button></article>
    </section>
    <section class="panel"><div class="eyebrow">SCAN GUARDRAILS</div><div class="safety-chips"><span>Private/loopback IPv4 only</span><span>TCP connect only</span><span>Light service detection</span><span>No NSE or OS detection</span><span>Scope checked by Rust backend</span><span>256 hosts / 1,000 ports max</span><span>Cancel running scan</span></div></section>`;
}

function renderHistory(project: Project | undefined): string {
  const records = history.filter((record) => record.projectId === project?.id);
  if (!project) return `<section class="panel empty-state"><h2>Create a project first</h2></section>`;
  return `<section class="panel"><div class="panel-heading"><div><div class="eyebrow">LOCAL RECORDS</div><h2>${records.length} saved scan${records.length === 1 ? "" : "s"}</h2></div></div>
    ${records.length ? `<div class="history-list">${records.map((record) => `<div class="history-item"><div class="history-date">${new Date(record.date).toLocaleString()}</div><div><strong>${escapeHtml(record.target)}</strong><small>${escapeHtml(record.profile)} profile · ${parseResults(record.xml).length} open port(s)</small></div><button class="small-button load-record" data-id="${record.id}">VIEW RESULTS</button></div>`).join("")}</div>` : `<div class="empty-row">Scan history is stored locally on this device.</div>`}
  </section>`;
}

function renderReports(project: Project | undefined): string {
  if (!project) return `<section class="panel empty-state"><h2>Create a project to build reports</h2><button class="button primary" id="empty-new-project">＋ CREATE PROJECT</button></section>`;
  const records = history.filter((record) => record.projectId === project.id);
  const results = records.flatMap((record) => parseResults(record.xml));
  const hosts = new Set(results.map((result) => result.host));
  const services = new Map<string, number>();
  for (const result of results) services.set(result.service, (services.get(result.service) ?? 0) + 1);
  const serviceRows = [...services.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  return `<div class="stats-grid">
      <div class="stat-card"><span>COMPLETED SCANS</span><strong>${records.length}</strong><small>saved to this device</small></div>
      <div class="stat-card"><span>UNIQUE HOSTS</span><strong>${hosts.size}</strong><small>with discovered open services</small></div>
      <div class="stat-card"><span>OPEN PORT OBSERVATIONS</span><strong>${results.length}</strong><small>across saved scans</small></div>
      <div class="stat-card"><span>DEFINED SCOPE</span><strong>${project.scope.length}</strong><small>private IPv4 entries</small></div>
    </div>
    <section class="panel"><div class="panel-heading"><div><div class="eyebrow">PROJECT SUMMARY</div><h2>${escapeHtml(project.name)}</h2></div><div class="export-actions"><button class="small-button" id="export-project-report">PROJECT JSON</button><button class="small-button" id="export-history-report">HISTORY CSV</button></div></div>
    ${serviceRows.length ? `<div class="table-wrap"><table><thead><tr><th>SERVICE</th><th>OBSERVATIONS</th></tr></thead><tbody>${serviceRows.map(([name, count]) => `<tr><td>${escapeHtml(name)}</td><td>${count}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">Complete a scan to populate project reporting.</div>`}
    </section>
    <section class="panel"><div class="panel-heading"><div><div class="eyebrow">LATEST ACTIVITY</div><h2>Recent scan records</h2></div></div>
    ${records.length ? `<div class="history-list">${records.slice(0, 10).map((record) => `<div class="history-item"><div class="history-date">${new Date(record.date).toLocaleString()}</div><div><strong>${escapeHtml(record.target)}</strong><small>${escapeHtml(record.profile)} · ${parseResults(record.xml).length} open port(s)</small></div><button class="small-button load-record" data-id="${record.id}">VIEW</button></div>`).join("")}</div>` : `<div class="empty-row">No scan records yet.</div>`}
    </section>`;
}

function resultTable(results: PortResult[]): string {
  return `<div class="table-wrap"><table><thead><tr><th>HOST</th><th>PORT</th><th>SERVICE</th><th>VERSION</th></tr></thead><tbody>${results.map((result) => `<tr class="result-row" data-search="${escapeHtml(`${result.host} ${result.port} ${result.service} ${result.version}`.toLowerCase())}"><td><code>${escapeHtml(result.host)}</code></td><td><strong>${escapeHtml(result.port)}</strong></td><td>${escapeHtml(result.service)}</td><td>${escapeHtml(result.version)}</td></tr>`).join("")}</tbody></table></div>`;
}

function addProject(): void {
  dialog = "project";
  openMenu = "";
  render();
  requestAnimationFrame(() => app.querySelector<HTMLInputElement>("#project-name")?.focus());
}

function createProject(name: string): void {
  if (!name.trim()) return;
  const project = { id: crypto.randomUUID(), name: name.trim(), scope: [] };
  projects = [project, ...projects];
  selectedProjectId = project.id;
  page = "overview";
  latestResults = [];
  latestError = "";
  dialog = null;
  save();
  render();
}

function bindEvents(): void {
  app.querySelectorAll<HTMLButtonElement>(".menu-trigger").forEach((button) => button.addEventListener("click", () => {
    openMenu = openMenu === button.dataset.menu ? "" : button.dataset.menu ?? "";
    render();
  }));
  app.querySelectorAll<HTMLButtonElement>(".menu-item").forEach((button) => button.addEventListener("click", () => {
    const action = button.dataset.action;
    openMenu = "";
    render();
    if (action === "new-project") addProject();
    else if (action === "export-project") exportProject();
    else if (action === "import-project") app.querySelector<HTMLInputElement>("#import-file")?.click();
    else if (action?.startsWith("view-")) {
      page = action.slice(5);
      render();
    } else if (action === "new-scan") {
      page = "overview";
      render();
      app.querySelector<HTMLInputElement>("#scan-target")?.focus();
    } else if (action === "clear-history") {
      if (currentProject()) {
        dialog = "clear-history";
        render();
      }
    } else if (action === "about") {
      dialog = "about";
      render();
    } else render();
  }));
  app.querySelector("#project-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    const name = app.querySelector<HTMLInputElement>("#project-name")?.value ?? "";
    createProject(name);
  });
  app.querySelectorAll<HTMLElement>("[data-dismiss-dialog]").forEach((element) => element.addEventListener("click", (event) => {
    if (event.target === element || element.matches("button")) {
      dialog = null;
      render();
    }
  }));
  app.querySelector("#confirm-clear-history")?.addEventListener("click", () => {
    const project = currentProject();
    if (project) {
      history = history.filter((record) => record.projectId !== project.id);
      latestResults = [];
      save();
    }
    dialog = null;
    render();
  });
  app.querySelector("#dismiss-notice")?.addEventListener("click", () => {
    noticeMessage = "";
    render();
  });
  app.querySelector<HTMLInputElement>("#import-file")?.addEventListener("change", importProject);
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
    render();
    app.querySelector<HTMLInputElement>("#scan-target")?.focus();
  });
  app.querySelector<HTMLSelectElement>("#scan-profile")?.addEventListener("change", (event) => {
    app.querySelector("#custom-ports-wrap")?.classList.toggle("hidden", (event.currentTarget as HTMLSelectElement).value !== "custom");
  });
  app.querySelector<HTMLInputElement>("#result-search")?.addEventListener("input", (event) => {
    const query = (event.currentTarget as HTMLInputElement).value.trim().toLowerCase();
    resultQuery = query;
    app.querySelectorAll<HTMLTableRowElement>(".result-row").forEach((row) => {
      row.hidden = !row.dataset.search?.includes(query);
    });
  });
  app.querySelector<HTMLFormElement>("#scope-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    const input = app.querySelector<HTMLInputElement>("#scope-input")!;
    const value = input.value.trim();
    if (!isAllowedScopeEntry(value)) {
      noticeMessage = "Enter a valid private or loopback IPv4 address/CIDR (up to 4,096 addresses).";
      render();
      return;
    }
    const project = currentProject();
    if (!project) return;
    if (project.scope.includes(value)) {
      noticeMessage = "That target is already in this project's scope.";
      render();
      return;
    }
    project.scope.push(value);
    noticeMessage = "";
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
  app.querySelector("#cancel-scan")?.addEventListener("click", cancelScan);
  app.querySelectorAll<HTMLButtonElement>(".load-record").forEach((button) => button.addEventListener("click", () => {
    const record = history.find((item) => item.id === button.dataset.id);
    if (!record) return;
    latestResults = parseResults(record.xml);
    latestError = "";
    page = "overview";
    render();
  }));
  app.querySelector("#export-results")?.addEventListener("click", exportCsv);
  app.querySelector("#export-json")?.addEventListener("click", exportScanJson);
  app.querySelector("#export-html")?.addEventListener("click", exportScanHtml);
  app.querySelector("#export-project-report")?.addEventListener("click", exportProject);
  app.querySelector("#export-history-report")?.addEventListener("click", exportHistoryCsv);
}

function downloadFile(filename: string, contents: string, type: string): void {
  const url = URL.createObjectURL(new Blob([contents], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportProject(): void {
  const project = currentProject();
  if (!project) {
    noticeMessage = "Create or select a project before exporting.";
    render();
    return;
  }
  const data = {
    format: "nmap-command-center-project",
    version: 1,
    exportedAt: new Date().toISOString(),
    project,
    history: history.filter((record) => record.projectId === project.id),
  };
  downloadFile(`${project.name.replace(/[^a-z0-9-_]+/gi, "-").toLowerCase() || "project"}.ncc.json`, JSON.stringify(data, null, 2), "application/json");
}

async function importProject(event: Event): Promise<void> {
  const input = event.currentTarget as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  try {
    if (file.size > 20 * 1024 * 1024) throw new Error("Project export exceeds the 20 MB import limit.");
    const data: unknown = JSON.parse(await file.text());
    if (!data || typeof data !== "object") throw new Error("The selected file is not a project export.");
    const imported = data as { format?: string; version?: number; project?: Partial<Project>; history?: ScanRecord[] };
    if (imported.format !== "nmap-command-center-project" || imported.version !== 1 ||
        typeof imported.project?.name !== "string" || !Array.isArray(imported.project.scope)) {
      throw new Error("Unsupported or invalid project file.");
    }
    if (imported.project.scope.some((entry) => typeof entry !== "string" || !isAllowedScopeEntry(entry))) {
      throw new Error("Project contains an invalid or out-of-scope target.");
    }
    const project: Project = {
      id: crypto.randomUUID(),
      name: imported.project.name.trim().slice(0, 64) || "Imported project",
      scope: imported.project.scope.filter((item): item is string => typeof item === "string"),
    };
    const oldId = imported.project.id;
    const importedHistory: ScanRecord[] = [];
    if (Array.isArray(imported.history)) {
      for (const record of imported.history) {
        if (!record || record.projectId !== oldId || typeof record.target !== "string" ||
            typeof record.profile !== "string" || typeof record.date !== "string" ||
            typeof record.xml !== "string" || record.xml.length > 2_000_000 ||
            typeof record.command !== "string") continue;
        try {
          parseResults(record.xml);
          importedHistory.push({ ...record, id: crypto.randomUUID(), projectId: project.id });
        } catch {
          continue;
        }
      }
    }
    projects = [project, ...projects];
    history = [...importedHistory, ...history].slice(0, 100);
    selectedProjectId = project.id;
    page = "overview";
    latestResults = [];
    noticeMessage = "";
    save();
    render();
  } catch (error) {
    noticeMessage = `Import failed: ${String(error)}`;
    render();
  } finally {
    input.value = "";
  }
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
  const scanId = crypto.randomUUID();
  activeScanId = scanId;
  scanProgress = `Starting Nmap · ${target}`;
  running = true;
  render();
  try {
    scanUnlisteners.push(
      await listen<ScanProgressEvent>("nmap-progress", (event) => {
        if (event.payload.scanId !== activeScanId) return;
        scanProgress = event.payload.message;
        render();
      }),
    );
    scanUnlisteners.push(
      await listen<ScanCompleteEvent>("nmap-complete", (event) => {
        if (event.payload.scanId !== activeScanId) return;
        try {
          latestResults = parseResults(event.payload.output.xml);
        } catch (error) {
          latestError = `Could not parse Nmap results: ${String(error)}`;
          finishScan();
          return;
        }
        const record: ScanRecord = {
          id: crypto.randomUUID(),
          projectId: project.id,
          target,
          profile,
          date: new Date().toISOString(),
          xml: event.payload.output.xml,
          command: event.payload.output.command,
        };
        history.unshift(record);
        history = history.slice(0, 100);
        save();
        finishScan();
      }),
    );
    scanUnlisteners.push(
      await listen<ScanErrorEvent>("nmap-error", (event) => {
        if (event.payload.scanId !== activeScanId) return;
        latestError = event.payload.error;
        finishScan();
      }),
    );
    await invoke("start_scan", {
      scanId,
      target,
      scope: project.scope,
      profile,
      customPorts,
      authorized,
    });
  } catch (error) {
    latestError = String(error);
    finishScan();
  }
}

function finishScan(): void {
  running = false;
  activeScanId = null;
  for (const unlisten of scanUnlisteners) unlisten();
  scanUnlisteners = [];
  render();
}

async function cancelScan(): Promise<void> {
  if (!activeScanId) return;
  scanProgress = "Requesting cancellation…";
  render();
  try {
    await invoke("cancel_scan", { scanId: activeScanId });
  } catch (error) {
    latestError = String(error);
    render();
  }
}

function exportCsv(): void {
  const rows = [["Host", "Port", "Service", "Version"], ...latestResults.map((item) => [item.host, item.port, item.service, item.version])];
  const csv = rows.map((row) => row.map((field) => `"${field.replaceAll('"', '""')}"`).join(",")).join("\r\n");
  downloadFile("nmap-results.csv", csv, "text/csv;charset=utf-8");
}

function exportScanJson(): void {
  const project = currentProject();
  if (!project || latestResults.length === 0) return;
  downloadFile(
    "nmap-scan-report.json",
    JSON.stringify({
      application: "Nmap Command Center",
      exportedAt: new Date().toISOString(),
      project: project.name,
      results: latestResults,
    }, null, 2),
    "application/json",
  );
}

function exportScanHtml(): void {
  const project = currentProject();
  if (!project || latestResults.length === 0) return;
  const rows = latestResults.map((item) =>
    `<tr><td>${escapeHtml(item.host)}</td><td>${escapeHtml(item.port)}</td><td>${escapeHtml(item.service)}</td><td>${escapeHtml(item.version)}</td></tr>`,
  ).join("");
  const html = `<!doctype html><meta charset="utf-8"><title>Nmap scan report</title>
  <style>body{font:14px ui-monospace,monospace;background:#020b04;color:#43ff83;padding:2rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #176531;padding:.6rem;text-align:left}th{color:#20ff68}</style>
  <h1>Nmap scan report</h1><p>Project: ${escapeHtml(project.name)} · Exported: ${escapeHtml(new Date().toLocaleString())}</p>
  <table><thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Version</th></tr></thead><tbody>${rows}</tbody></table>`;
  downloadFile("nmap-scan-report.html", html, "text/html;charset=utf-8");
}

function exportHistoryCsv(): void {
  const project = currentProject();
  if (!project) return;
  const records = history.filter((record) => record.projectId === project.id);
  const rows = [["Date", "Target", "Profile", "Open ports", "Command"]];
  for (const record of records) {
    rows.push([
      record.date,
      record.target,
      record.profile,
      String(parseResults(record.xml).length),
      record.command,
    ]);
  }
  const csv = rows.map((row) => row.map((field) => `"${field.replaceAll('"', '""')}"`).join(",")).join("\r\n");
  downloadFile("nmap-project-history.csv", csv, "text/csv;charset=utf-8");
}

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element) || !event.target.closest(".menu-wrap")) {
    if (openMenu) {
      openMenu = "";
      render();
    }
  }
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && (dialog || openMenu)) {
    dialog = null;
    openMenu = "";
    render();
  }
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "n") {
    event.preventDefault();
    addProject();
  }
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && currentProject()?.scope.length) {
    event.preventDefault();
    page = "overview";
    render();
    app.querySelector<HTMLInputElement>("#scan-target")?.focus();
  }
});

render();
