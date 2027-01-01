/* Web Audit Studio - dashboard SPA */
const API = "";
let currentView = "overview";
let pollTimer = null;
let pagination = {};

// Global error handler: show any JS error on the page so it's never silent.
window.addEventListener("error", (e) => {
  const c = document.getElementById("content");
  if (c) {
    c.innerHTML = '<div class="panel"><span style="color:var(--critical)">JavaScript Error: ' +
      (e.message || "unknown") + ' at ' + (e.filename || "") + ":" + (e.lineno || "?") +
      '</span></div>';
  }
});

// Live vulnerability notifications: tracks the finding index already shown so
// only *new* findings raise a toast. Reset when a new scan replaces state.
let lastFindingIndex = 0;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s === null || s === undefined ? "" : s).replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

function getCookie(name) {
  const m = document.cookie.match(new RegExp("(^|; )" + name + "=([^;]*)"));
  return m ? decodeURIComponent(m[2]) : "";
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (opts.method && opts.method !== "GET") headers["X-CSRF-Token"] = getCookie("was_csrf");
  const res = await fetch(API + path, { ...opts, headers });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || res.statusText);
  }
  return res.json();
}

async function download(path, filename) {
  const res = await fetch(API + path);
  if (!res.ok) throw new Error("download failed");
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

/* ---------- Live vulnerability notifications ---------- */
function showToast(f) {
  const stack = $("notifyStack");
  if (!stack) return;
  const d = f.details || {};
  const where = f.endpoint_url + (d.parameter ? "  |  parameter: " + d.parameter : "")
    + (d.vector ? "  |  vector: " + d.vector : "");
  const payload = d.payload
    ? `<div class="ntoast-payload"><b>Payload:</b> ${esc(d.payload)}</div>`
    : (d.indicator
        ? `<div class="ntoast-payload"><b>Indicator:</b> ${esc(d.indicator)}</div>`
        : (f.evidence
            ? `<div class="ntoast-payload"><b>Evidence:</b> ${esc(f.evidence)}</div>` : ""));
  const toast = document.createElement("div");
  toast.className = "notify-toast " + (f.severity || "high");
  toast.innerHTML = `
    <div class="ntoast-head">
      <span class="ntoast-badge">${esc(f.severity || "high")}</span>
      <span class="ntoast-cat">${esc(f.category)}</span>
    </div>
    <div class="ntoast-where">${esc(where)}</div>
    ${payload}`;
  toast.title = "Click to view full finding detail";
  toast.addEventListener("click", () => showDetail(f));
  stack.appendChild(toast);
  // auto-dismiss after 12s
  setTimeout(() => {
    toast.classList.add("hide");
    setTimeout(() => toast.remove(), 300);
  }, 12000);
  // keep at most 5 toasts visible
  while (stack.children.length > 5) stack.removeChild(stack.firstChild);
}

async function pollNotifications() {
  try {
    const data = await api(`/api/notifications?since=${lastFindingIndex}`);
    // A new scan replaces the finding list with a fresh state; if the total
    // dropped below our index, reset so we don't miss the new scan's findings.
    if (data.total < lastFindingIndex) {
      lastFindingIndex = 0;
      return pollNotifications();
    }
    for (const f of data.items) showToast(f);
    lastFindingIndex += data.new;
  } catch (e) { /* notification polling is best-effort */ }
}

const VIEW_TITLES = {
  overview: "Overview", endpoints: "Endpoint Discovery", dataleaks: "Data Leak Intelligence",
  vulns: "Vulnerabilities", xss: "XSS Intelligence", domxss: "DOM XSS Analysis", sqli: "SQLi Intelligence", http: "HTTP Response Intelligence",
  access: "Access Control", headers: "Security Headers & Cookies",
  forms: "Forms & Parameters", activity: "Scan Activity", reports: "Reports & Exports",
};

document.querySelectorAll(".nav-item").forEach((el) => {
  el.addEventListener("click", () => switchView(el.dataset.view));
});

function switchView(view) {
  currentView = view;
  document.querySelectorAll(".nav-item").forEach((el) =>
    el.classList.toggle("active", el.dataset.view === view));
  $("viewTitle").textContent = VIEW_TITLES[view] || view;
  render();
}

/* ---------- Overview ---------- */
async function renderOverview() {
  const data = await api("/api/overview");
  if (!data.summary) {
    $("content").innerHTML = '<div class="panel">No scan yet. Start a scan from the Overview or open the scan dialog.</div>' +
      '<button class="btn btn-primary" onclick="openScanModal()">Start Scan</button>';
    return;
  }
  const s = data.summary;
  const stats = [
    ["Endpoints", s.endpoints], ["Pages visited", s.pages_visited], ["JS files", s.js_files],
    ["Unique params", s.unique_params], ["Data leaks", s.data_leaks],
    ["XSS cases", s.xss_cases], ["SQLi cases", s.sqli_cases],
    ["HTTP observations", s.http_anomalies], ["Access observations", s.access_observations],
    ["Security findings", s.security_findings],
  ];
  const sev = data.severity || {};
  const sevTags = Object.entries(sev).map(([k, v]) =>
    `<span class="sev-tag ${k}">${k}: ${v}</span>`).join("");
  $("content").innerHTML = `
    <div class="stat-grid">${stats.map(([l, v]) =>
      `<div class="stat"><div class="label">${esc(l)}</div><div class="value">${v}</div></div>`).join("")}</div>
    <div class="panel"><h3>Findings by severity</h3><div class="sev-row">${sevTags}</div></div>
    <div class="panel"><h3>Scan</h3>
      <div>Target: <span class="mono">${esc(s.target)}</span></div>
      <div>Status: ${esc(s.status)}</div>
      <button class="btn btn-primary" style="margin-top:10px" onclick="openScanModal()">Start New Scan</button>
      <button class="btn" style="margin-top:10px;margin-left:8px" onclick="switchView('reports')">Reports</button>
    </div>`;
}

/* ---------- Generic table view ---------- */
function tableView(config) {
  return async () => {
    if (!pagination[config.key]) pagination[config.key] = { page: 1, search: "", severity: "", status: "", category: "" };
    const p = pagination[config.key];
    const params = new URLSearchParams({ page: p.page, page_size: config.pageSize || 25 });
    if (p.search) params.set("search", p.search);
    if (p.severity) params.set("severity", p.severity);
    if (p.status) params.set("status", p.status);
    if (p.category) params.set("category", p.category);
    const data = await api(config.endpoint + "?" + params.toString());
    const cols = config.columns;
    const rows = data.items.map((item, i) =>
      `<tr onclick='showDetail(${JSON.stringify(item).replace(/'/g, "&#39;")})'>` +
      cols.map((c) => `<td class="${c.mono ? "mono" : ""}">${c.render ? c.render(item) : esc(item[c.key])}</td>`).join("") +
      `</tr>`).join("");
    const head = cols.map((c) => `<th>${esc(c.label)}</th>`).join("");
    const pages = Math.max(1, Math.ceil(data.total / (config.pageSize || 25)));
    $("content").innerHTML = `
      <div class="toolbar">
        <input type="text" placeholder="Search..." value="${esc(p.search)}" oninput="updateSearch('${config.key}', this.value)">
        ${config.severityFilter ? `<select onchange="updateSel('${config.key}','severity',this.value)">
          <option value="">All severity</option>${["critical","high","medium","low","informational"].map(o=>`<option ${p.severity===o?"selected":""}>${o}</option>`).join("")}</select>` : ""}
        ${config.statusFilter ? `<select onchange="updateSel('${config.key}','status',this.value)">
          <option value="">All status</option>${config.statusFilter.map(o=>`<option ${p.status===o?"selected":""}>${o}</option>`).join("")}</select>` : ""}
        ${config.categoryFilter ? `<select onchange="updateSel('${config.key}','category',this.value)">
          <option value="">All types</option>${config.categoryFilter.map(o=>`<option ${p.category===o?"selected":""}>${o}</option>`).join("")}</select>` : ""}
        <div class="spacer"></div>
        <span class="badge">${data.total} total</span>
      </div>
      <div class="panel" style="padding:0;overflow:auto">
        <table><thead><tr>${head}</tr></thead><tbody>${rows || `<tr><td colspan="${cols.length}">No data</td></tr>`}</tbody></table>
      </div>
      <div class="pager">
        <button class="btn" ${p.page <= 1 ? "disabled" : ""} onclick="gotoPage('${config.key}', ${p.page - 1})">Prev</button>
        <span>Page ${p.page} / ${pages}</span>
        <button class="btn" ${p.page >= pages ? "disabled" : ""} onclick="gotoPage('${config.key}', ${p.page + 1})">Next</button>
      </div>`;
  };
}

function updateSearch(key, value) { pagination[key].search = value; pagination[key].page = 1; render(); }
function updateSel(key, field, value) { pagination[key][field] = value; pagination[key].page = 1; render(); }
function gotoPage(key, page) { pagination[key].page = page; render(); }

function showDetail(item) {
  $("detailTitle").textContent = "Detail";
  $("detailBody").textContent = JSON.stringify(item, null, 2);
  const m = $("detailModal");
  m.hidden = false;
  m.style.display = "flex";
}
$("closeDetailBtn").addEventListener("click", closeDetail);
function closeDetail() {
  const m = $("detailModal");
  m.hidden = true;
  m.style.display = "none";
}
// close the detail modal on Escape or on a backdrop click
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { closeDetail(); }
});
$("detailModal").addEventListener("click", (e) => {
  if (e.target === $("detailModal")) closeDetail();
});

/* ---------- View registry ---------- */
const VIEWS = {
  overview: renderOverview,
  endpoints: tableView({
    key: "endpoints", endpoint: "/api/endpoints",
    columns: [
      { key: "method", label: "Method" }, { key: "path", label: "Path", mono: true },
      { key: "source", label: "Source" }, { key: "status", label: "Status" },
      { key: "classification", label: "Class" }, { key: "params", label: "Params", render: (e) => esc((e.params || []).join(", ")) },
    ],
  }),
  vulns: tableView({
    key: "vulns", endpoint: "/api/findings?engine=injection", severityFilter: true,
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "category", label: "Vulnerability" },
      { key: "severity", label: "Severity", render: (f) => `<span class="sev-tag ${f.severity}">${f.severity}</span>` },
      { key: "confidence", label: "Confidence" }, { key: "evidence", label: "Evidence", mono: true },
      { key: "remediation", label: "Remediation" },
    ],
  }),
  dataleaks: tableView({
    key: "dataleaks", endpoint: "/api/findings?engine=data_leak",
    severityFilter: true,
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "category", label: "Category" },
      { key: "severity", label: "Severity", render: (f) => `<span class="sev-tag ${f.severity}">${f.severity}</span>` },
      { key: "confidence", label: "Confidence" }, { key: "evidence", label: "Evidence", mono: true },
      { key: "indicator_count", label: "Indicators" },
    ],
  }),
  xss: tableView({
    key: "xss", endpoint: "/api/xss", statusFilter: ["executed", "inconclusive", "blocked", "skipped", "failed"],
    categoryFilter: ["xss", "ssrf", "path_traversal", "js_execution"],
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "parameter", label: "Parameter" },
      { key: "case_id", label: "Case" }, { key: "category", label: "Type", render: (o) => `<span class="badge type-${esc(o.category)}">${esc(o.category)}</span>` },
      { key: "status", label: "Status", render: (o) => `<span class="badge ${o.status}">${o.status}</span>` },
      { key: "notes", label: "Notes" },
    ],
  }),
  domxss: async () => {
    const data = await api("/api/dom_xss");
    const paths = Object.keys(data || {}).sort();
    if (!paths.length) {
      $("content").innerHTML = '<div class="panel">No DOM XSS indicators found. The crawler analyzes inline scripts for untrusted-data sources (location.href, document.URL) flowing into executable sinks (innerHTML, eval, document.write).</div>';
      return;
    }
    const cards = paths.map((path) => {
      const findings = data[path];
      const flows = findings.filter((f) => f.has_flow);
      const badge = flows.length
        ? '<span class="sev-tag high">potential flow</span>'
        : '<span class="sev-tag low">source + sink</span>';
      const scripts = findings.map((f, i) => `
        <div class="domxss-script">
          <div class="domxss-head">
            <span class="badge type-js_execution">Script ${f.script_index + 1}</span>
            ${f.has_flow ? '<span class="sev-tag high">controlled variable flows to sink</span>' : '<span class="sev-tag low">source and sink present</span>'}
          </div>
          <div class="domxss-grid">
            <div><b>Source lines:</b> ${f.source_lines.join(", ") || "-"}</div>
            <div><b>Sink lines:</b> ${f.sink_lines.join(", ") || "-"}</div>
            <div><b>Controlled vars:</b> ${f.controlled_variables.length ? f.controlled_variables.join(", ") : "-"}</div>
          </div>
        </div>`).join("");
      return `<div class="panel">
        <h3>${esc(path)} ${badge}</h3>
        <div style="margin-bottom:10px;color:var(--muted)">${findings.length} script(s) with source->sink indicators</div>
        ${scripts}
      </div>`;
    }).join("");
    $("content").innerHTML = `
      <div class="panel"><p style="color:var(--muted)">DOM XSS analysis scans inline JavaScript for <b>sources</b> (location.href, document.URL, window.name) and <b>sinks</b> (innerHTML, eval, document.write). When a controlled variable flows from a source to a sink, the page is flagged for manual review. JavaScript is never executed - this is static analysis only.</p></div>
      ${cards}`;
  },
  sqli: tableView({
    key: "sqli", endpoint: "/api/sqli", statusFilter: ["executed", "inconclusive", "blocked", "skipped", "failed"],
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "parameter", label: "Parameter" },
      { key: "case_id", label: "Case" }, { key: "category", label: "Dimension" },
      { key: "status", label: "Status", render: (o) => `<span class="badge ${o.status}">${o.status}</span>` },
      { key: "notes", label: "Notes" },
    ],
  }),
  http: tableView({
    key: "http", endpoint: "/api/http",
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "test_name", label: "Test" },
      { key: "status", label: "Status" }, { key: "content_type", label: "Content-Type" },
      { key: "length", label: "Length" }, { key: "body_fingerprint", label: "Fingerprint", mono: true },
      { key: "elapsed_ms", label: "ms" },
    ],
  }),
  access: tableView({
    key: "access", endpoint: "/api/access",
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "account_a", label: "Account A" },
      { key: "account_b", label: "Account B" },
      { key: "status", label: "Status", render: (o) => `<span class="badge ${o.status}">${o.status}</span>` },
      { key: "evidence", label: "Evidence", mono: true }, { key: "notes", label: "Notes" },
    ],
  }),
  headers: tableView({
    key: "headers", endpoint: "/api/headers", severityFilter: true,
    columns: [
      { key: "endpoint_url", label: "Endpoint", mono: true }, { key: "category", label: "Check" },
      { key: "severity", label: "Severity", render: (f) => `<span class="sev-tag ${f.severity}">${f.severity}</span>` },
      { key: "confidence", label: "Confidence" }, { key: "evidence", label: "Evidence", mono: true },
      { key: "remediation", label: "Remediation" },
    ],
  }),
  forms: tableView({
    key: "forms", endpoint: "/api/forms",
    columns: [
      { key: "endpoint_url", label: "Action", mono: true }, { key: "method", label: "Method" },
      { key: "fields", label: "Fields", render: (f) => esc((f.fields || []).map((x) => x.name + ":" + x.type).join(", ")) },
      { key: "has_password", label: "Password field", render: (f) => f.has_password ? "yes" : "no" },
    ],
  }),
};

async function renderActivity() {
  const [act, cov] = await Promise.all([api("/api/activity"), api("/api/coverage")]);
  const items = (act.activity || []).slice().reverse().map((a) => {
    const t = new Date(a.t * 1000).toLocaleTimeString();
    return `<div class="activity-item ${a.level}"><span class="time">${t}</span><span class="msg">${esc(a.message)}</span></div>`;
  }).join("");
  const errors = (act.errors || []).map((e) =>
    `<div class="activity-item error"><span class="time">${new Date(e.t * 1000).toLocaleTimeString()}</span><span class="msg">${esc(e.message)} (${esc(e.context)})</span></div>`).join("");
  $("content").innerHTML = `
    <div class="panel"><h3>Progress & activity</h3><div class="activity-list">${items || "No activity"}</div></div>
    <div class="panel"><h3>Coverage</h3>
      <div>XSS/Injection: ${esc(cov.xss || "-")}</div>
      <div style="margin-top:6px">SQLi: ${esc(cov.sqli || "-")}</div>
      ${cov.xss_by_category && Object.keys(cov.xss_by_category).length ? `
        <div style="margin-top:10px"><b>Injection by type</b>
        <div class="sev-row">
          ${Object.entries(cov.xss_by_category).map(([k,v]) =>
            `<span class="badge type-${esc(k)}">${esc(k)}: ${v}</span>`).join("")}
        </div></div>` : ""}
    </div>
    ${errors ? `<div class="panel"><h3>Errors</h3><div class="activity-list">${errors}</div></div>` : ""}`;
}

async function renderReports() {
  const has = (await api("/api/status")).scan;
  $("content").innerHTML = `
    <div class="panel"><h3>Export current assessment</h3>
      <p style="color:var(--muted);margin-bottom:12px">Exports are generated from the live scan data. Evidence is redacted.</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button class="btn btn-primary" onclick="dl('/api/report/json','was_report.json')">Download JSON</button>
        <button class="btn btn-primary" onclick="dl('/api/report/html','was_report.html')">Download HTML</button>
        <button class="btn" onclick="dl('/api/report/csv/endpoints','endpoints.csv')">CSV: Endpoints</button>
        <button class="btn" onclick="dl('/api/report/csv/data_leaks','data_leaks.csv')">CSV: Data Leaks</button>
        <button class="btn" onclick="dl('/api/report/csv/xss','xss.csv')">CSV: XSS</button>
        <button class="btn" onclick="dl('/api/report/csv/sqli','sqli.csv')">CSV: SQLi</button>
        <button class="btn" onclick="dl('/api/report/csv/http_anomalies','http.csv')">CSV: HTTP</button>
        <button class="btn" onclick="dl('/api/report/csv/access','access.csv')">CSV: Access</button>
      </div>
      ${has ? "" : '<p style="color:var(--critical);margin-top:10px">No scan data yet. Start a scan first.</p>'}
    </div>`;
}
window.dl = download;
window.switchView = switchView;
window.openScanModal = openScanModal;
window.showDetail = showDetail;
window.closeDetail = closeDetail;
window.closeScanModal = closeScanModal;
window.updateSearch = updateSearch;
window.updateSel = updateSel;
window.gotoPage = gotoPage;

async function render() {
  try {
    if (currentView === "activity") return renderActivity();
    if (currentView === "reports") return renderReports();
    return await VIEWS[currentView]();
  } catch (e) {
    $("content").innerHTML = `<div class="panel"><span style="color:var(--critical)">Error: ${esc(e.message)}</span></div>`;
  }
}

/* ---------- Scan control ---------- */
function openScanModal() {
  const m = $("scanModal");
  m.hidden = false;
  m.style.display = "flex";
}
function closeScanModal() {
  const m = $("scanModal");
  m.hidden = true;
  m.style.display = "none";
}
$("cancelScanBtn").addEventListener("click", closeScanModal);
$("scanModal").addEventListener("click", (e) => {
  if (e.target === $("scanModal")) closeScanModal();
});
$("startScanBtn").addEventListener("click", async () => {
  const target = $("targetInput").value.trim();
  if (!target) return alert("Enter a target URL");
  const config = {
    max_pages: +$("cfgMaxPages").value, max_depth: +$("cfgMaxDepth").value,
    delay: +$("cfgDelay").value, timeout: +$("cfgTimeout").value,
    max_concurrency: +$("cfgConc").value, xss_cases_per_param: +$("cfgXss").value,
    sqli_cases_per_param: +$("cfgSqli").value,
    test_all_endpoints: $("cfgTestAll").checked,
  };
  const origins = $("cfgOrigins").value.split(",").map((s) => s.trim()).filter(Boolean);
  try {
    await api("/api/scan/start", { method: "POST", body: JSON.stringify({ target, config, extra_origins: origins }) });
    $("scanModal").hidden = true;
    $("targetInput").value = "";
    startPolling();
  } catch (e) { alert(e.message); }
});
$("stopBtn").addEventListener("click", async () => {
  try { await api("/api/scan/stop", { method: "POST", body: "{}" }); } catch (e) { alert(e.message); }
});

async function refreshStatus() {
  const data = await api("/api/status");
  const pill = $("scanStatus");
  if (!data.running) {
    pill.textContent = "idle"; pill.className = "status-pill";
    $("stopBtn").disabled = true;
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  } else {
    const scan = data.scan || {};
    pill.textContent = scan.status || "running";
    pill.className = "status-pill running";
    $("stopBtn").disabled = false;
    if (currentView === "overview" || currentView === "activity") render();
  }
  pollNotifications();
}

function startPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(refreshStatus, 1500);
}

(async function init() {
  // seed the notification index from the current total so pre-existing
  // findings (from a prior/ongoing scan) don't all raise toasts on load
  try {
    const ov = await api("/api/overview");
    if (ov.summary && typeof ov.summary.total_findings === "number") {
      lastFindingIndex = ov.summary.total_findings;
    }
  } catch (e) { /* best-effort */ }
  await refreshStatus();
  render();
  setInterval(refreshStatus, 3000);
})();
