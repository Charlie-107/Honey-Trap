const fragmentToken = new URLSearchParams(location.hash.slice(1)).get("workspace");
if (fragmentToken) {
  localStorage.setItem("netscope-workspace-token", fragmentToken);
  history.replaceState(null, "", location.pathname);
}
const sharedMatch = location.pathname.match(/^\/share\/([A-Za-z0-9_-]+)\/?$/);
const sharedToken = sharedMatch?.[1] || null;
const state = { token: sharedToken ? null : (fragmentToken || localStorage.getItem("netscope-workspace-token")), sharedToken, data: null, query: "", timer: null, lastFocused: null };
document.documentElement.dataset.globalTheme = localStorage.getItem("netscope-global-theme") || "light";
const $ = (selector) => document.querySelector(selector);
const elements = {
  welcome: $("#welcomeView"), workspace: $("#workspaceView"), create: $("#createWorkspace"), forget: $("#forgetWorkspace"),
  pairPanel: $("#pairPanel"), pairCode: $("#pairCode"), newPairCode: $("#newPairCode"), installCommand: $("#installCommand"), copy: $("#copyCommand"),
  agentCount: $("#agentCount"), deviceCount: $("#deviceCount"), serviceCount: $("#serviceCount"), statusCount: $("#statusCount"),
  agentList: $("#agentList"), deviceRows: $("#deviceRows"), deviceEmpty: $("#deviceEmpty"), eventList: $("#eventList"),
  search: $("#deviceSearch"), refreshTime: $("#refreshTime"), toast: $("#toast"),
  statusText: $("#workspaceStatusText"), themeToggle: $("#globalThemeToggle"),
  statusDetail: $("#workspaceStatusDetail"), createShare: $("#createShareLink"), sharePanel: $("#shareLinkPanel"),
  shareLink: $("#shareLink"), shareHelp: $("#shareLinkHelp"), copyShare: $("#copyShareLink"), revokeShare: $("#revokeShareLink"),
  sharedNotice: $("#sharedNotice"), manualToggle: $("#toggleManualEntry"), manualForm: $("#manualDeviceForm"),
  manualCancel: $("#cancelManualEntry"),
  drawerBackdrop: $("#globalDrawerBackdrop"), drawer: $("#globalDeviceDrawer"), drawerClose: $("#globalDrawerClose"),
  drawerTitle: $("#globalDrawerTitle"), drawerSubtitle: $("#globalDrawerSubtitle"), drawerFacts: $("#globalDrawerFacts"),
  drawerInsights: $("#globalDrawerInsights"), drawerServices: $("#globalDrawerServices"),
};

function text(tag, className, value) { const node = document.createElement(tag); if (className) node.className = className; node.textContent = value; return node; }
function toast(message, error = false) { elements.toast.textContent = message; elements.toast.className = `toast show${error ? " error" : ""}`; clearTimeout(toast.timer); toast.timer = setTimeout(() => { elements.toast.className = "toast"; }, 3500); }

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (options.body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { ...options, headers });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function commandFor(code) {
  return `git clone https://github.com/Charlie-107/Honey-Trap.git && cd Honey-Trap/network-inventory && python3 agent.py --server ${location.origin} --pair ${code} && python3 agent.py`;
}

function showWorkspace(updatePath = false) {
  document.body.classList.add("workspace-active");
  elements.welcome.hidden = true;
  document.querySelector(".principles").hidden = true;
  elements.workspace.hidden = false;
  if (updatePath && location.pathname !== "/inventory") history.pushState(null, "", "/inventory");
}

function openWorkspaceView(view, updatePath = true) {
  const selected = ["inventory", "agents", "activity"].includes(view) ? view : "inventory";
  document.querySelectorAll(".workspace-pane").forEach((pane) => { pane.hidden = pane.id !== `${selected}Pane`; });
  document.querySelectorAll(".dash-nav-item").forEach((button) => button.classList.toggle("active", button.dataset.workspaceView === selected));
  if (updatePath && location.pathname !== `/${selected}`) history.pushState(null, "", `/${selected}`);
}

async function createWorkspace() {
  try {
    elements.create.disabled = true;
    const data = await request("/api/global/workspaces", { method: "POST", body: "{}" });
    state.token = data.workspaceToken;
    localStorage.setItem("netscope-workspace-token", state.token);
    showWorkspace(true);
    setPairCode(data.pairCode);
    await refresh();
  } catch (error) { toast(error.message, true); } finally { elements.create.disabled = false; }
}

function setPairCode(code) { elements.pairCode.textContent = `${code.slice(0, 4)}-${code.slice(4)}`; elements.installCommand.textContent = commandFor(code); }

async function newPairCode() { try { const data = await request("/api/global/pair-code", { method: "POST", body: "{}" }); setPairCode(data.pairCode); toast("New pairing code created."); } catch (error) { toast(error.message, true); } }

function renderAgents(data) {
  if (!data.agents.length) { elements.agentList.replaceChildren(text("div", "empty", "No agent paired yet.")); return; }
  elements.agentList.replaceChildren(...data.agents.map((agent) => {
    const card = document.createElement("article"); card.className = "agent-card";
    const top = document.createElement("div");
    const lastSeen = agent.lastSeen ? new Date(agent.lastSeen) : null;
    const connected = lastSeen && Date.now() - lastSeen.getTime() < 30_000;
    const title = document.createElement("div"); title.append(text("strong", "", agent.name), text("small", "", `Last seen ${lastSeen ? lastSeen.toLocaleString() : "never"}`));
    top.append(title, text("span", `online-pill${connected ? "" : " offline"}`, connected ? "Connected" : "Offline")); card.append(top);
    const networks = document.createElement("div"); networks.className = "network-list";
    if (!agent.networks.length) networks.append(text("p", "empty-inline", "Waiting for private network report..."));
    agent.networks.forEach((network) => {
      const row = document.createElement("div");
      const copy = document.createElement("div"); copy.append(text("span", "mono", network.cidr), text("small", "", network.interface));
      const button = text("button", "scan-network", "Run authorized scan"); button.type = "button";
      button.addEventListener("click", () => startScan(agent.id, network.cidr, button)); row.append(copy, button); networks.append(row);
    });
    card.append(networks); return card;
  }));
}

function openDeviceProfile(device, agentName) {
  state.lastFocused = document.activeElement;
  const services = device.services || [];
  const names = services.map((service) => service.name.toLowerCase());
  const roles = [];
  if (names.some((name) => ["http", "https", "http-proxy"].includes(name))) roles.push("Web interface");
  if (names.some((name) => ["ssh", "telnet"].includes(name))) roles.push("Remote administration");
  if (names.includes("domain")) roles.push("DNS service");
  if (names.some((name) => ["rtsp", "mqtt", "coap"].includes(name))) roles.push("IoT communications");
  if (names.some((name) => ["ipp", "printer", "jetdirect"].includes(name))) roles.push("Printing");
  const encrypted = services.filter((service) => service.secure || ["https", "ssh", "mqtts"].includes(service.name.toLowerCase())).length;
  const identified = [device.hostname, device.vendor && device.vendor !== "Unknown vendor" ? device.vendor : null].filter(Boolean).length;
  elements.drawerTitle.textContent = device.name || "Unknown device";
  elements.drawerSubtitle.textContent = `${device.group || "Other"} / ${device.typeLabel || "Unknown"}`;
  const facts = [["Observed by", agentName], ["Hostname", device.hostname || "Not resolved"], ["Manufacturer", device.vendor || "Unknown vendor"], ["Response time", device.latencyMs === null || device.latencyMs === undefined ? "Not measured" : `${device.latencyMs} ms`], ["Last confirmed", device.lastSeen ? new Date(device.lastSeen).toLocaleString() : "Unknown"]];
  elements.drawerFacts.replaceChildren(...facts.map(([label, value]) => { const item = document.createElement("div"); item.append(text("span", "", label), text("strong", "", value)); return item; }));
  const insights = [["Likely role", roles.length ? roles.join(", ") : "No role inferred from exposed services"], ["Identity confidence", identified === 2 ? "Hostname and manufacturer identified" : (identified === 1 ? "Partially identified" : "Limited identity evidence")], ["Service exposure", services.length ? `${services.length} open service${services.length === 1 ? "" : "s"} observed` : "No open service found in the top 50 TCP ports"], ["Protected services", services.length ? `${encrypted} of ${services.length} identified as encrypted` : "No transport assessment available"]];
  elements.drawerInsights.replaceChildren(...insights.map(([label, value]) => { const item = document.createElement("div"); item.append(text("span", "", label), text("strong", "", value)); return item; }));
  elements.drawerServices.replaceChildren(...(services.length ? services.map((service) => { const item = document.createElement("div"); item.append(text("strong", "", service.name.toUpperCase()), text("span", "mono", `${service.port}/${service.protocol}`), text("p", "", service.detail || "No product or version fingerprint available.")); return item; }) : [text("div", "empty", "No exposed service was identified in the bounded scan.")]));
  elements.drawerBackdrop.hidden = false;
  elements.drawer.classList.add("open");
  elements.drawer.setAttribute("aria-hidden", "false");
  elements.drawerClose.focus();
}

function closeDeviceProfile() {
  if (!elements.drawer.classList.contains("open")) return;
  elements.drawer.classList.remove("open");
  elements.drawer.setAttribute("aria-hidden", "true");
  elements.drawerBackdrop.hidden = true;
  state.lastFocused?.focus();
}

async function startScan(agentId, network, button) {
  try { button.disabled = true; await request("/api/global/scans", { method: "POST", body: JSON.stringify({ agentId, network }) }); toast(`Scan queued for ${network}.`); await refresh(); }
  catch (error) { toast(error.message, true); button.disabled = false; }
}

function renderDevices(data) {
  const agents = Object.fromEntries(data.agents.map((agent) => [agent.id, agent.name]));
  const query = state.query.toLowerCase();
  const devices = data.devices.filter((device) => [device.name, device.ip, device.mac, device.vendor, ...(device.services || []).map((service) => `${service.name} ${service.port}`)].filter(Boolean).join(" ").toLowerCase().includes(query));
  elements.deviceRows.replaceChildren(...devices.map((device) => {
    const row = document.createElement("tr"); row.className = "global-device-row"; row.tabIndex = 0;
    const identity = document.createElement("td"); identity.dataset.label = "Device"; identity.append(text("strong", "device-name", device.name || "Unknown device"), text("small", "", device.vendor || "Unknown vendor"));
    const services = (device.services || []).map((service) => `${service.name}:${service.port}`).join(", ") || "None found";
    const agentName = device.source === "manual" ? "Manual entry" : (agents[device.agentId] || "Network scan");
    const cells = [
      ["Agent", "", agentName], ["Type", "", device.typeLabel || "Unknown"], ["IP address", "mono", device.ip],
      ["MAC address", "mono", device.mac || "Not available"], ["Services", "service-copy", services],
    ].map(([label, className, value]) => { const cell = text("td", className, value); cell.dataset.label = label; return cell; });
    row.append(identity, ...cells);
    row.addEventListener("click", () => openDeviceProfile(device, agentName));
    row.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openDeviceProfile(device, agentName); } });
    return row;
  }));
  elements.deviceEmpty.hidden = devices.length > 0;
}

function renderEvents(data) {
  elements.eventList.replaceChildren(...(data.events.length ? data.events.map((event) => {
    const item = document.createElement("div"); item.className = `event ${event.kind}`;
    const copy = document.createElement("div"); copy.append(text("strong", "", event.title), text("p", "", event.detail));
    item.append(text("span", "event-dot", ""), copy, text("time", "", new Date(event.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))); return item;
  }) : [text("div", "empty", "No activity yet.")]));
}

function render(data) {
  state.data = data; const services = data.devices.reduce((sum, device) => sum + (device.services || []).length, 0); const active = data.tasks.some((task) => ["pending", "running"].includes(task.status));
  const latestTask = data.tasks[0];
  const completed = latestTask?.status === "complete";
  elements.agentCount.textContent = data.agents.length; elements.deviceCount.textContent = data.devices.length; elements.serviceCount.textContent = services; elements.statusCount.textContent = active ? "Scanning" : (completed ? "Complete" : "Idle");
  elements.statusText.textContent = active ? "Agent scan in progress" : (data.shared ? (completed ? "Latest scan saved" : "Shared inventory") : (data.agents.length ? "Workspace synchronized" : "Connect your first agent"));
  elements.statusDetail.textContent = data.shared
    ? (latestTask?.completedAt ? `Last scan completed ${new Date(latestTask.completedAt).toLocaleString()}.` : "Manually added devices and saved scan results.")
    : "Only paired agents can scan their directly connected private networks.";
  if (data.pairCode) setPairCode(data.pairCode);
  if (!data.shared) {
    elements.sharePanel.hidden = !data.shareActive;
    elements.shareLink.value = "";
    elements.shareHelp.textContent = data.shareActive
      ? "A share link is active. Create a new link to copy it, or revoke access."
      : "Anyone with this link can view the device inventory. You can revoke it at any time.";
  }
  elements.pairPanel.classList.toggle("compact", data.agents.length > 0); elements.refreshTime.textContent = `Updated ${new Date().toLocaleTimeString()}`;
  renderAgents(data); renderDevices(data); renderEvents(data);
}

async function refresh() {
  if (!state.token && !state.sharedToken) return;
  try { render(await request(state.sharedToken ? `/api/global/shared/${encodeURIComponent(state.sharedToken)}` : "/api/global/workspace")); }
  catch (error) { if (error.message === "Unauthorized.") { localStorage.removeItem("netscope-workspace-token"); state.token = null; location.reload(); } else toast(error.message, true); }
}

async function createShareLink() {
  try {
    const data = await request("/api/global/share", { method: "POST", body: "{}" });
    elements.shareLink.value = `${location.origin}/share/${data.shareToken}`;
    elements.sharePanel.hidden = false;
    elements.shareHelp.textContent = "Anyone with this link can view the device inventory. You can revoke it at any time.";
    toast("Read-only share link created.");
    await refresh();
    elements.shareLink.value = `${location.origin}/share/${data.shareToken}`;
  } catch (error) { toast(error.message, true); }
}

async function revokeShareLink() {
  try {
    await request("/api/global/share/revoke", { method: "POST", body: "{}" });
    elements.sharePanel.hidden = true;
    elements.shareLink.value = "";
    toast("Share link revoked.");
    await refresh();
  } catch (error) { toast(error.message, true); }
}

async function addManualDevice(event) {
  event.preventDefault();
  const formData = new FormData(elements.manualForm);
  const device = Object.fromEntries(formData.entries());
  try {
    await request("/api/global/manual-devices", { method: "POST", body: JSON.stringify(device) });
    elements.manualForm.reset();
    elements.manualForm.hidden = true;
    toast("Device saved to inventory.");
    await refresh();
  } catch (error) { toast(error.message, true); }
}

elements.create.addEventListener("click", createWorkspace); elements.newPairCode.addEventListener("click", newPairCode);
elements.createShare.addEventListener("click", createShareLink); elements.revokeShare.addEventListener("click", revokeShareLink);
elements.copyShare.addEventListener("click", async () => {
  if (!elements.shareLink.value) { toast("Create a new share link first.", true); return; }
  try { await navigator.clipboard.writeText(elements.shareLink.value); toast("Share link copied."); }
  catch { toast("Could not copy the link. Select and copy it manually.", true); }
});
elements.manualToggle.addEventListener("click", () => { elements.manualForm.hidden = !elements.manualForm.hidden; if (!elements.manualForm.hidden) elements.manualForm.elements.name.focus(); });
elements.manualCancel.addEventListener("click", () => { elements.manualForm.reset(); elements.manualForm.hidden = true; });
elements.manualForm.addEventListener("submit", addManualDevice);
elements.copy.addEventListener("click", async () => { await navigator.clipboard.writeText(elements.installCommand.textContent); toast("Install command copied."); });
elements.search.addEventListener("input", (event) => { state.query = event.target.value.trim(); if (state.data) renderDevices(state.data); });
elements.forget.addEventListener("click", () => { if (confirm("Forget this workspace token in this browser?")) { localStorage.removeItem("netscope-workspace-token"); location.href = "/global"; } });
document.querySelectorAll(".dash-nav-item").forEach((button) => button.addEventListener("click", () => openWorkspaceView(button.dataset.workspaceView)));
document.querySelectorAll("[data-open-view]").forEach((button) => button.addEventListener("click", () => openWorkspaceView(button.dataset.openView)));
elements.themeToggle.addEventListener("click", () => {
  const next = document.documentElement.dataset.globalTheme === "dark" ? "light" : "dark";
  document.documentElement.dataset.globalTheme = next;
  localStorage.setItem("netscope-global-theme", next);
});
elements.drawerClose.addEventListener("click", closeDeviceProfile);
elements.drawerBackdrop.addEventListener("click", closeDeviceProfile);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeDeviceProfile();
  if (event.key === "Tab" && elements.drawer.classList.contains("open")) {
    const focusable = [...elements.drawer.querySelectorAll('button, [href], input, select, [tabindex]:not([tabindex="-1"])')];
    const first = focusable[0]; const last = focusable.at(-1);
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }
});
window.addEventListener("popstate", () => openWorkspaceView(location.pathname.slice(1), false));

if (state.sharedToken) {
  document.body.classList.add("workspace-active", "shared-mode");
  elements.welcome.hidden = true;
  document.querySelector(".principles").hidden = true;
  elements.workspace.hidden = false;
  elements.sharedNotice.hidden = false;
  openWorkspaceView("inventory", false);
  refresh();
  state.timer = setInterval(refresh, 5000);
} else if (state.token) {
  const requestedView = ["inventory", "agents", "activity"].includes(location.pathname.slice(1)) ? location.pathname.slice(1) : "inventory";
  showWorkspace(location.pathname === "/global" || location.pathname === "/");
  openWorkspaceView(requestedView, false);
  refresh();
  state.timer = setInterval(refresh, 3000);
}
