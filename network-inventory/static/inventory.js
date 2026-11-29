const state = {
  devices: [],
  filter: "all",
  typeFilter: "all",
  serviceFilter: "all",
  query: "",
  sortKey: "name",
  sortDirection: "asc",
  pollTimer: null,
  liveTimer: null,
  scanning: false,
  lastFocused: null,
};

const elements = {
  networkSelect: document.querySelector("#networkSelect"),
  scanDepth: document.querySelector("#scanDepth"),
  addDeviceButton: document.querySelector("#addDeviceButton"),
  addDeviceDialog: document.querySelector("#addDeviceDialog"),
  addDeviceForm: document.querySelector("#addDeviceForm"),
  manualIp: document.querySelector("#manualIp"),
  manualName: document.querySelector("#manualName"),
  manualMac: document.querySelector("#manualMac"),
  manualType: document.querySelector("#manualType"),
  manualCancel: document.querySelector("#manualCancel"),
  scanButton: document.querySelector("#scanButton"),
  scanButtonText: document.querySelector("#scanButtonText"),
  liveToggle: document.querySelector("#liveToggle"),
  statusPulse: document.querySelector("#statusPulse"),
  statusTitle: document.querySelector("#statusTitle"),
  statusDetail: document.querySelector("#statusDetail"),
  lastScan: document.querySelector("#lastScan"),
  totalCount: document.querySelector("#totalCount"),
  iotCount: document.querySelector("#iotCount"),
  otherCount: document.querySelector("#otherCount"),
  serviceCount: document.querySelector("#serviceCount"),
  allBadge: document.querySelector("#allBadge"),
  iotBadge: document.querySelector("#iotBadge"),
  otherBadge: document.querySelector("#otherBadge"),
  searchInput: document.querySelector("#searchInput"),
  typeFilter: document.querySelector("#typeFilter"),
  serviceFilter: document.querySelector("#serviceFilter"),
  exportCsv: document.querySelector("#exportCsv"),
  exportJson: document.querySelector("#exportJson"),
  resultCount: document.querySelector("#resultCount"),
  deviceRows: document.querySelector("#deviceRows"),
  emptyState: document.querySelector("#emptyState"),
  emptyTitle: document.querySelector("#emptyTitle"),
  emptyDetail: document.querySelector("#emptyDetail"),
  drawerBackdrop: document.querySelector("#drawerBackdrop"),
  deviceDrawer: document.querySelector("#deviceDrawer"),
  drawerClose: document.querySelector("#drawerClose"),
  drawerTitle: document.querySelector("#drawerTitle"),
  drawerSubtitle: document.querySelector("#drawerSubtitle"),
  drawerFacts: document.querySelector("#drawerFacts"),
  drawerInsights: document.querySelector("#drawerInsights"),
  drawerServiceCount: document.querySelector("#drawerServiceCount"),
  drawerServices: document.querySelector("#drawerServices"),
  toast: document.querySelector("#toast"),
};

function text(tag, className, value) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = value;
  return node;
}

function showToast(message, isError = false) {
  elements.toast.textContent = message;
  elements.toast.className = `toast show${isError ? " error" : ""}`;
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => { elements.toast.className = "toast"; }, 3500);
}

async function copyValue(value, label) {
  try {
    await navigator.clipboard.writeText(value);
    showToast(`${label} copied to clipboard.`);
  } catch (_error) {
    showToast(`Could not copy ${label.toLowerCase()}.`, true);
  }
}

async function request(url, options) {
  const response = await fetch(url, options);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status})`);
  return payload;
}

function setScanning(scanning, phase) {
  state.scanning = scanning;
  elements.scanButton.disabled = scanning || !elements.networkSelect.value;
  elements.scanButton.classList.toggle("scanning", scanning);
  elements.scanButtonText.textContent = scanning ? "Scanning..." : "Run scan";
  elements.statusPulse.className = `pulse ${scanning ? "active" : "idle"}`;
  if (scanning) {
    elements.statusTitle.textContent = phase || "Scan in progress";
    elements.statusDetail.textContent = `Inspecting authorized hosts on ${elements.networkSelect.value}.`;
  }
}

function formatDate(value) {
  if (!value) return "No scans yet";
  return `Last scan ${new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value))}`;
}

function deviceGlyph(type) {
  const glyphs = { iot: "\u2302", network: "\u2318", computer: "\u25b1", mobile: "\u25af", printer: "\u25a4", unknown: "?" };
  return glyphs[type] || "?";
}

function createServiceBadge(service) {
  const badge = document.createElement("div");
  badge.className = "service-badge";
  badge.append(text("strong", "", service.name.toUpperCase()));
  badge.append(text("span", "mono", `${service.port}/${service.protocol}`));
  return badge;
}

function openDrawer(device) {
  state.lastFocused = document.activeElement;
  elements.drawerTitle.textContent = device.name;
  elements.drawerSubtitle.textContent = `${device.group} / ${device.typeLabel}`;
  elements.drawerFacts.replaceChildren();
  [["IP address", device.ip], ["MAC address", device.mac || "Not available"], ["Device group", device.group], ["Device type", device.typeLabel], ["Hostname", device.hostname || "Not resolved"], ["Manufacturer", device.vendor], ["Response time", device.latencyMs === null ? "Not measured" : `${device.latencyMs} ms`], ["Last confirmed", new Date(device.lastSeen).toLocaleString()]].forEach(([label, value]) => {
    const fact = document.createElement("div");
    fact.append(text("span", "", label), text("strong", label.includes("address") ? "mono" : "", value));
    elements.drawerFacts.append(fact);
  });
  if (device.manual) {
    const removeRow = document.createElement("div");
    const removeButton = text("button", "export-button", "Remove manual device");
    removeButton.type = "button";
    removeButton.addEventListener("click", async () => {
      try {
        await request(`/api/devices/${encodeURIComponent(device.id)}`, { method: "DELETE" });
        closeDrawer();
        showToast(`${device.name} removed from the inventory.`);
        await refreshStatus();
      } catch (error) {
        showToast(error.message, true);
      }
    });
    removeRow.append(removeButton);
    elements.drawerFacts.append(removeRow);
  }
  const services = device.services || [];
  const serviceNames = services.map((service) => service.name.toLowerCase());
  const roles = [];
  if (serviceNames.some((name) => ["http", "https", "http-proxy"].includes(name))) roles.push("Web interface");
  if (serviceNames.some((name) => ["ssh", "telnet"].includes(name))) roles.push("Remote administration");
  if (serviceNames.includes("domain")) roles.push("DNS service");
  if (serviceNames.some((name) => ["rtsp", "mqtt", "coap"].includes(name))) roles.push("IoT communications");
  if (serviceNames.some((name) => ["ipp", "printer", "jetdirect"].includes(name))) roles.push("Printing");
  const encrypted = services.filter((service) => service.secure || ["https", "ssh", "mqtts"].includes(service.name.toLowerCase())).length;
  const identitySignals = [device.hostname, device.vendor !== "Unknown vendor" ? device.vendor : null].filter(Boolean).length;
  const insights = [
    ["Likely role", roles.length ? roles.join(", ") : "No role inferred from exposed services"],
    ["Identity confidence", identitySignals === 2 ? "Hostname and manufacturer identified" : (identitySignals === 1 ? "Partially identified" : "Limited identity evidence")],
    ["Service exposure", services.length ? `${services.length} open service${services.length === 1 ? "" : "s"} in the bounded scan` : "No open service found in the top 50 TCP ports"],
    ["Protected services", services.length ? `${encrypted} of ${services.length} identified as encrypted` : "No transport assessment available"],
  ];
  elements.drawerInsights.replaceChildren(...insights.map(([label, value]) => {
    const item = document.createElement("div");
    item.append(text("span", "", label), text("strong", "", value));
    return item;
  }));
  elements.drawerServiceCount.textContent = `${services.length} found`;
  if (!services.length) {
    elements.drawerServices.replaceChildren(text("div", "quiet-state", "No open service was identified in the top 50 TCP ports."));
  } else {
    elements.drawerServices.replaceChildren(...services.map((service) => {
      const card = document.createElement("div");
      card.className = "drawer-service";
      const heading = document.createElement("div");
      heading.append(createServiceBadge(service));
      if (service.secure) heading.append(text("span", "tls-pill", "TLS"));
      card.append(heading, text("p", service.detail ? "" : "muted-value", service.detail || "No product or version fingerprint available."));
      return card;
    }));
  }
  elements.drawerBackdrop.hidden = false;
  elements.deviceDrawer.classList.add("open");
  elements.deviceDrawer.setAttribute("aria-hidden", "false");
  document.body.classList.add("drawer-open");
  elements.drawerClose.focus();
}

function closeDrawer() {
  if (!elements.deviceDrawer.classList.contains("open")) return;
  elements.deviceDrawer.classList.remove("open");
  elements.deviceDrawer.setAttribute("aria-hidden", "true");
  elements.drawerBackdrop.hidden = true;
  document.body.classList.remove("drawer-open");
  state.lastFocused?.focus();
}

function createAddressCell(label, value) {
  const cell = document.createElement("td");
  cell.className = `mono copy-cell${value ? "" : " muted-value"}`;
  cell.dataset.label = label;
  cell.append(text("span", "", value || "Not available"));
  if (value) {
    const copyButton = text("button", "copy-button", "Copy");
    copyButton.type = "button";
    copyButton.setAttribute("aria-label", `Copy ${label.toLowerCase()} ${value}`);
    copyButton.addEventListener("click", (event) => {
      event.stopPropagation();
      copyValue(value, label);
    });
    cell.append(copyButton);
  }
  return cell;
}

function labelCell(cell, label) {
  cell.dataset.label = label;
  return cell;
}

function createDeviceRow(device) {
  const row = document.createElement("tr");
  row.className = "clickable-row";
  row.tabIndex = 0;
  row.setAttribute("aria-label", `Open details for ${device.name}`);
  row.addEventListener("click", () => openDrawer(device));
  row.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      openDrawer(device);
    }
  });
  const identityCell = document.createElement("td");
  identityCell.dataset.label = "Device";
  const identity = document.createElement("div");
  identity.className = "device-cell";
  identity.append(text("span", `device-avatar${device.group === "IoT" ? " iot" : ""}`, deviceGlyph(device.type)));
  const identityCopy = document.createElement("div");
  identityCopy.append(text("span", "device-name", device.name));
  identityCopy.append(text("span", "device-meta", device.manual ? "Added manually" : (device.hostname ? "Resolved hostname" : "Generated identity")));
  identity.append(identityCopy);
  identityCell.append(identity);
  const groupCell = document.createElement("td");
  groupCell.dataset.label = "Group / Type";
  groupCell.append(text("span", `group-pill${device.group === "IoT" ? " iot" : ""}`, device.group));
  groupCell.append(text("span", "type-label", device.typeLabel));
  const servicesCell = document.createElement("td");
  servicesCell.dataset.label = "Services";
  const serviceButton = text("button", `service-button${device.services?.length ? " found" : ""}`, device.services?.length ? `${device.services.length} open` : "None found");
  serviceButton.type = "button";
  serviceButton.addEventListener("click", (event) => { event.stopPropagation(); openDrawer(device); });
  servicesCell.append(serviceButton);
  const statusCell = document.createElement("td");
  statusCell.dataset.label = "Status";
  statusCell.append(text("span", "online", device.manual ? "Manual entry" : (device.latencyMs === null ? "Online" : `Online / ${device.latencyMs} ms`)));
  row.append(
    identityCell,
    groupCell,
    createAddressCell("IP address", device.ip),
    createAddressCell("MAC address", device.mac),
    labelCell(text("td", device.vendor === "Unknown vendor" ? "muted-value" : "", device.vendor), "Manufacturer"),
    servicesCell,
    statusCell,
  );
  return row;
}

function compareDevices(left, right) {
  const values = {
    name: [left.name, right.name],
    group: [`${left.group} ${left.typeLabel}`, `${right.group} ${right.typeLabel}`],
    ip: [left.ip, right.ip],
    vendor: [left.vendor, right.vendor],
    services: [left.services?.length || 0, right.services?.length || 0],
    latency: [left.latencyMs ?? Number.MAX_SAFE_INTEGER, right.latencyMs ?? Number.MAX_SAFE_INTEGER],
  }[state.sortKey] || [left.name, right.name];
  const result = typeof values[0] === "number"
    ? values[0] - values[1]
    : String(values[0]).localeCompare(String(values[1]), undefined, { numeric: true, sensitivity: "base" });
  return state.sortDirection === "asc" ? result : -result;
}

function visibleDevices() {
  const query = state.query.toLowerCase();
  return state.devices.filter((device) => {
    const services = device.services || [];
    const serviceText = services.map((service) => `${service.name} ${service.port} ${service.detail || ""}`).join(" ");
    const haystack = [device.name, device.ip, device.mac, device.vendor, device.typeLabel, serviceText].filter(Boolean).join(" ").toLowerCase();
    const groupMatches = state.filter === "all" || device.group === state.filter;
    const typeMatches = state.typeFilter === "all" || device.type === state.typeFilter;
    const servicesMatch = state.serviceFilter === "all"
      || (state.serviceFilter === "open" && services.length > 0)
      || (state.serviceFilter === "none" && services.length === 0);
    return groupMatches && typeMatches && servicesMatch && haystack.includes(query);
  }).sort(compareDevices);
}

function syncTypeFilter() {
  const selected = state.typeFilter;
  const types = [...new Map(state.devices.map((device) => [device.type, device.typeLabel])).entries()]
    .sort((left, right) => left[1].localeCompare(right[1]));
  elements.typeFilter.replaceChildren(new Option("All device types", "all"));
  types.forEach(([value, label]) => elements.typeFilter.add(new Option(label, value)));
  state.typeFilter = types.some(([value]) => value === selected) ? selected : "all";
  elements.typeFilter.value = state.typeFilter;
}

function updateSortHeaders() {
  document.querySelectorAll(".sort-button").forEach((button) => {
    const active = button.dataset.sort === state.sortKey;
    const indicator = button.querySelector("span");
    indicator.textContent = active ? (state.sortDirection === "asc" ? "\u2191" : "\u2193") : "";
    button.closest("th").setAttribute("aria-sort", active ? (state.sortDirection === "asc" ? "ascending" : "descending") : "none");
  });
}

function render() {
  const iot = state.devices.filter((device) => device.group === "IoT").length;
  const serviceTotal = state.devices.reduce((total, device) => total + (device.services?.length || 0), 0);
  elements.totalCount.textContent = state.devices.length;
  elements.iotCount.textContent = iot;
  elements.otherCount.textContent = state.devices.length - iot;
  elements.serviceCount.textContent = serviceTotal;
  elements.allBadge.textContent = state.devices.length;
  elements.iotBadge.textContent = iot;
  elements.otherBadge.textContent = state.devices.length - iot;
  const visible = visibleDevices();
  elements.deviceRows.replaceChildren(...visible.map(createDeviceRow));
  elements.emptyState.hidden = visible.length > 0;
  elements.emptyTitle.textContent = state.devices.length ? "No matching devices" : "No devices mapped";
  elements.emptyDetail.textContent = state.devices.length
    ? "Adjust the search or filters to see more of the current inventory."
    : "Run a current scan or enable live monitoring. No demo devices are shown.";
  elements.resultCount.textContent = `${visible.length} device${visible.length === 1 ? "" : "s"}`;
  elements.exportCsv.disabled = visible.length === 0;
  elements.exportJson.disabled = visible.length === 0;
  updateSortHeaders();
}

function download(content, type, extension) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([content], { type }));
  link.download = `netscope-inventory-${new Date().toISOString().slice(0, 10)}.${extension}`;
  link.click();
  URL.revokeObjectURL(link.href);
}

function exportCsv() {
  const quote = (value) => `"${String(value ?? "").replaceAll('"', '""')}"`;
  const rows = visibleDevices().map((device) => [
    device.name, device.hostname, device.group, device.typeLabel, device.ip, device.mac,
    device.vendor, device.latencyMs, (device.services || []).map((service) => `${service.port}/${service.protocol} ${service.name}`).join("; "),
  ]);
  const headings = ["Name", "Hostname", "Group", "Type", "IP address", "MAC address", "Manufacturer", "Latency (ms)", "Services"];
  download([headings, ...rows].map((row) => row.map(quote).join(",")).join("\n"), "text/csv;charset=utf-8", "csv");
  showToast(`${rows.length} device${rows.length === 1 ? "" : "s"} exported as CSV.`);
}

function exportJson() {
  const devices = visibleDevices();
  download(JSON.stringify({ exportedAt: new Date().toISOString(), count: devices.length, devices }, null, 2), "application/json", "json");
  showToast(`${devices.length} device${devices.length === 1 ? "" : "s"} exported as JSON.`);
}

async function loadNetworks() {
  try {
    const data = await request("/api/interfaces");
    elements.networkSelect.replaceChildren();
    const available = data.networks.filter((network) => network.scannable).sort((left, right) => {
      const rank = (network) => network.interface.startsWith("wl") ? 0 : (network.interface.startsWith("vm") ? 2 : 1);
      return rank(left) - rank(right);
    });
    if (!available.length) {
      elements.networkSelect.add(new Option("No scannable local network", ""));
      elements.networkSelect.disabled = true;
      elements.scanButton.disabled = true;
      return;
    }
    available.forEach((network) => {
      const medium = network.interface.startsWith("wl") ? "Wi-Fi" : (network.interface.startsWith("vm") ? "Virtual" : "Wired");
      elements.networkSelect.add(new Option(`${network.cidr} / ${network.interface} / ${medium}`, network.cidr));
    });
    elements.scanButton.disabled = false;
  } catch (error) {
    showToast(error.message, true);
  }
}

async function refreshStatus() {
  try {
    const data = await request("/api/status");
    state.devices = data.devices || [];
    syncTypeFilter();
    setScanning(data.scanning, data.phase);
    const live = data.live || { enabled: false };
    elements.liveToggle.checked = Boolean(live.enabled);
    elements.lastScan.textContent = formatDate(data.lastScanAt);
    if (data.error) {
      elements.statusPulse.className = "pulse error";
      elements.statusTitle.textContent = "Scan failed";
      elements.statusDetail.textContent = data.error;
    } else if (!data.scanning && data.lastScanAt) {
      elements.statusPulse.className = "pulse complete";
      elements.statusTitle.textContent = live.enabled ? "Live monitoring active" : "Inventory current";
      elements.statusDetail.textContent = live.enabled
        ? `${state.devices.length} devices on ${live.network || data.network}; rescanning every ${live.intervalSeconds}s.`
        : `${state.devices.length} online devices found on ${data.network} in ${data.durationSeconds} seconds.`;
    } else if (!data.scanning) {
      elements.statusTitle.textContent = live.enabled ? "Live monitoring active" : "Ready to discover";
      elements.statusDetail.textContent = live.enabled
        ? `Rescanning ${live.network} every ${live.intervalSeconds}s.`
        : "Choose a local network and run your first scan.";
    }
    render();
    if (!state.pollTimer) state.pollTimer = window.setInterval(refreshStatus, 3000);
  } catch (error) {
    showToast(error.message, true);
  }
}

async function runScan() {
  if (state.scanning || !elements.networkSelect.value) return;
  window.clearTimeout(state.liveTimer);
  try {
    setScanning(true);
    await request("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ network: elements.networkSelect.value, depth: elements.scanDepth.value }) });
    await refreshStatus();
  } catch (error) {
    setScanning(false);
    showToast(error.message, true);
  }
}

async function setLiveMonitoring(enabled) {
  try {
    await request("/api/live", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled,
        network: elements.networkSelect.value,
        depth: elements.scanDepth.value,
        intervalSeconds: 60,
      }),
    });
    showToast(enabled ? "Live monitoring on: the server rescans every 60 seconds." : "Live monitoring off.");
    await refreshStatus();
  } catch (error) {
    elements.liveToggle.checked = !enabled;
    showToast(error.message, true);
  }
}

function openAddDevice() {
  elements.addDeviceForm.reset();
  elements.addDeviceDialog.showModal();
  elements.manualIp.focus();
}

async function submitManualDevice(event) {
  event.preventDefault();
  const payload = {
    ip: elements.manualIp.value.trim(),
    name: elements.manualName.value.trim(),
    mac: elements.manualMac.value.trim(),
    type: elements.manualType.value,
  };
  try {
    await request("/api/devices", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    elements.addDeviceDialog.close();
    showToast(`${payload.name || payload.ip} added to the inventory.`);
    await refreshStatus();
  } catch (error) {
    showToast(error.message, true);
  }
}

elements.scanButton.addEventListener("click", runScan);
elements.addDeviceButton.addEventListener("click", openAddDevice);
elements.manualCancel.addEventListener("click", () => elements.addDeviceDialog.close());
elements.addDeviceForm.addEventListener("submit", submitManualDevice);
elements.liveToggle.addEventListener("change", () => {
  const enabled = elements.liveToggle.checked;
  localStorage.setItem("netscope-live-monitor", String(enabled));
  if (enabled && !elements.networkSelect.value) {
    elements.liveToggle.checked = false;
    showToast("Choose a scannable network first.", true);
    return;
  }
  setLiveMonitoring(enabled);
});
elements.drawerClose.addEventListener("click", closeDrawer);
elements.drawerBackdrop.addEventListener("click", closeDrawer);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeDrawer();
  if (event.key === "Tab" && elements.deviceDrawer.classList.contains("open")) {
    const focusable = [...elements.deviceDrawer.querySelectorAll('button, [href], input, select, [tabindex]:not([tabindex="-1"])')];
    const first = focusable[0];
    const last = focusable.at(-1);
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }
});
elements.searchInput.addEventListener("input", (event) => { state.query = event.target.value.trim(); render(); });
elements.typeFilter.addEventListener("change", (event) => { state.typeFilter = event.target.value; render(); });
elements.serviceFilter.addEventListener("change", (event) => { state.serviceFilter = event.target.value; render(); });
elements.exportCsv.addEventListener("click", exportCsv);
elements.exportJson.addEventListener("click", exportJson);
document.querySelectorAll(".sort-button").forEach((button) => {
  button.addEventListener("click", () => {
    if (state.sortKey === button.dataset.sort) state.sortDirection = state.sortDirection === "asc" ? "desc" : "asc";
    else { state.sortKey = button.dataset.sort; state.sortDirection = "asc"; }
    render();
  });
});
document.querySelectorAll(".filter").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll(".filter").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    state.filter = button.dataset.filter;
    render();
  });
});

async function initialize() {
  await loadNetworks();
  await refreshStatus();
  const savedDepth = localStorage.getItem("netscope-scan-depth");
  if (["standard", "full", "iot"].includes(savedDepth)) elements.scanDepth.value = savedDepth;
}

elements.scanDepth.addEventListener("change", () => {
  localStorage.setItem("netscope-scan-depth", elements.scanDepth.value);
  if (elements.liveToggle.checked) setLiveMonitoring(true);
});

initialize();
