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
  const [ipText, prefixText] = value.split("/");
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
      app.querySelector("#dismiss-notice")?.addEventListener("click", () => {
        noticeMessage = "";
        render();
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
      </header>
      <nav class="menubar" aria-label="Application menu">
        ${menuButton("file", "File", [["new-project", "New project", "Ctrl+N"], ["export-project", "Export project…", ""], ["import-project", "Import project…", ""]])}
        ${menuButton("view", "View", [["view-overview", "Mission control", ""], ["view-scope", "Scope & targets", ""], ["view-profiles", "Scan profiles", ""], ["view-history", "Scan history", ""]])}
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
  if (dialog) app.insertAdjacentHTML("beforeend", renderDialog());
  bindEvents();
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
    <div class="dialog-body"><div class="dialog-icon">NCC</div><h2 id="dialog-title">Nmap Command Center</h2><p>Version 0.1.0 · A local desktop interface for organizing authorized Nmap assessments.</p><p>Scans are restricted to the project's explicitly defined private IPv4 scope.</p></div>
    <div class="dialog-actions"><button class="button primary" data-dismiss-dialog>OK</button></div>
  </section></div>`;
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
    const importedHistory = Array.isArray(imported.history)
      ? imported.history.filter((record) => record && record.projectId === oldId && typeof record.xml === "string")
        .map((record) => ({ ...record, id: crypto.randomUUID(), projectId: project.id }))
      : [];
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
  downloadFile("nmap-results.csv", csv, "text/csv;charset=utf-8");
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
