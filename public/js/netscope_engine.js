/**
 * NetScope Industrial Real-Time Packet Forensics Engine
 * Zero hardcoded or simulated data:
 *  - Connects via WebSocket to the real Scapy/Npcap + MaxMind GeoLite2 Capture Server (server.py)
 *  - Also supports direct client-side binary .pcap / .pcapng / .json parsing & live ipwho.is GeoIP
 */

class NetScopeEngine {
  constructor() {
    this.packets = [];
    this.filteredPackets = [];
    this.selectedPacketId = null;
    this.isCapturing = false;
    this.currentInterface = "";
    this.currentFilter = "";

    // Real-Time WebSocket Capture Agent
    this.ws = null;
    this.agentConnected = false;
    this.agentUrl = this.getDefaultAgentUrl();

    // Real I/O Telemetry (30-second real epoch buckets)
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);
    this.protocolCounts = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, TLS: 0, ICMP: 0, ARP: 0 };

    // Real Discovered LAN Devices (populated only from live traffic / ARP / PCAP)
    this.devices = [];

    // Real GeoIP Cache (populated only from MaxMind GeoLite2 backend or live ipwho.is API)
    this.geoCache = {};
    this.localPublicGeo = null;
    this.pendingGeoLookups = new Set();

    // GeoIP Map State
    this.leafletMap = null;
    this.mapLayerGroup = null;
    this.mapMarkersByIp = new Map();
    this.mapFilterMode = "both"; // 'both' | 'src' | 'dst'
    this.mapShowFlows = true;

    // Stream Modal State
    this.activeStreamPackets = [];
    this.streamViewMode = "ascii";
    this.streamClientIp = "";

    // UI Render Throttling
    this._renderTimer = null;
    this._pendingInitialFit = false;
    this._lastMapUpdate = 0;

    this.init();
  }

  getDefaultAgentUrl() {
    if (typeof window !== "undefined" && window.location) {
      const host = window.location.hostname;
      if (host === "127.0.0.1" || host === "localhost") {
        const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
        const port = window.location.port ? `:${window.location.port}` : ":8765";
        return `${proto}//127.0.0.1${port}/ws`;
      }
    }
    return "ws://127.0.0.1:8765/ws";
  }

  getAgentHttpBase() {
    try {
      const u = new URL(this.agentUrl);
      const httpProto = u.protocol === "wss:" ? "https:" : "http:";
      return `${httpProto}//${u.host}`;
    } catch (_) {
      return "http://127.0.0.1:8765";
    }
  }

  init() {
    this.setupEventListeners();
    this.initTabs();
    this.renderPacketTable();
    this.renderDeviceManager();
    this.initIOGraphs();
    this.updateStatsCounters();

    // Resolve local host public IP GeoIP (for mapping LAN anchor accurately) & connect to local agent
    this.resolveLocalPublicGeo();
    this.connectAgent(this.agentUrl, { silent: true });
  }

  setupEventListeners() {
    const urlInput = document.getElementById("agentUrlInput");
    if (urlInput) {
      urlInput.value = this.agentUrl;
    }

    document.getElementById("btnConnectAgent")?.addEventListener("click", () => {
      const val = document.getElementById("agentUrlInput")?.value.trim();
      if (val) this.agentUrl = val;
      this.connectAgent(this.agentUrl, { silent: false });
    });

    // Capture Toolbar Controls
    document.getElementById("btnStartCapture")?.addEventListener("click", () => this.startCapture());
    document.getElementById("btnStopCapture")?.addEventListener("click", () => this.stopCapture());
    document.getElementById("btnClearCapture")?.addEventListener("click", () => this.clearCapture());
    document.getElementById("btnExportPcap")?.addEventListener("click", () => this.exportPcap());
    document.getElementById("btnExportData")?.addEventListener("click", () => this.exportPackets());

    document.getElementById("interfaceSelect")?.addEventListener("change", (e) => {
      this.currentInterface = e.target.value;
    });

    // Display Filter Input
    const filterInput = document.getElementById("filterInput");
    if (filterInput) {
      filterInput.addEventListener("input", (e) => {
        this.currentFilter = e.target.value.trim();
        this.syncQuickFilterChips();
        this.applyFilter();
      });
    }

    // Quick Filter Chips
    document.querySelectorAll(".filter-chip").forEach(chip => {
      chip.addEventListener("click", () => {
        const val = chip.getAttribute("data-filter") || "";
        this.currentFilter = val;
        if (filterInput) filterInput.value = val;
        this.syncQuickFilterChips();
        this.applyFilter();
      });
    });

    // PCAP / JSON File Upload
    document.getElementById("pcapFileInput")?.addEventListener("change", (e) => this.handleFileUpload(e));

    // Follow TCP Stream Modal
    document.getElementById("btnFollowStream")?.addEventListener("click", () => this.openFollowStreamModal());
    document.getElementById("closeStreamModal")?.addEventListener("click", () => this.closeFollowStreamModal());
    document.getElementById("streamModal")?.addEventListener("click", (e) => {
      if (e.target.id === "streamModal") this.closeFollowStreamModal();
    });
    document.getElementById("btnStreamAscii")?.addEventListener("click", () => this.setStreamViewMode("ascii"));
    document.getElementById("btnStreamHex")?.addEventListener("click", () => this.setStreamViewMode("hex"));

    // Legal & Security Footer Modal
    document.querySelectorAll(".footer-legal-link").forEach(link => {
      link.addEventListener("click", (e) => {
        e.preventDefault();
        this.openLegalModal(link.getAttribute("data-legal"));
      });
    });
    document.getElementById("closeLegalModal")?.addEventListener("click", () => this.closeLegalModal());
    document.getElementById("legalModal")?.addEventListener("click", (e) => {
      if (e.target.id === "legalModal") this.closeLegalModal();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        this.closeFollowStreamModal();
        this.closeLegalModal();
      }
    });

    // GeoIP Map Controls
    document.getElementById("mapIpFilterMode")?.addEventListener("change", (e) => {
      this.mapFilterMode = e.target.value;
      this.updateGeoIPMap(true);
    });
    document.getElementById("mapShowFlows")?.addEventListener("change", (e) => {
      this.mapShowFlows = e.target.checked;
      this.updateGeoIPMap(false);
    });
    document.getElementById("btnMapFitBounds")?.addEventListener("click", () => this.fitMapBounds());

    // Device Manager Rescan
    document.getElementById("btnRescanDevices")?.addEventListener("click", () => this.rescanDevices());

    window.addEventListener("resize", () => {
      if (document.getElementById("tab-graphs")?.classList.contains("active")) {
        this.renderTelemetryGraphs();
      }
      if (this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
        this.leafletMap.invalidateSize();
      }
    });
  }

  // =========================================================
  // REAL-TIME WEBSOCKET CAPTURE AGENT
  // =========================================================
  connectAgent(url, options = {}) {
    if (typeof WebSocket === "undefined") return;

    if (this.ws) {
      try { this.ws.close(); } catch (_) {}
      this.ws = null;
    }

    try {
      const ws = new WebSocket(url);
      this.ws = ws;

      ws.onopen = () => {
        this.agentConnected = true;
        this.updateAgentStatusUI(true);
        if (!options.silent) {
          this.showToast("Connected to live NetScope Capture Agent.");
        }
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          this.handleAgentMessage(msg);
        } catch (err) {
          console.error("Invalid WebSocket message:", err);
        }
      };

      ws.onerror = () => {
        this.agentConnected = false;
        this.updateAgentStatusUI(false);
        if (!options.silent) {
          this.showToast(`Unable to reach Capture Agent at ${url}. Run 'python server.py' locally.`);
        }
      };

      ws.onclose = () => {
        const wasConnected = this.agentConnected;
        this.agentConnected = false;
        this.isCapturing = false;
        this.updateAgentStatusUI(false);
        this.updateCaptureButtonsUI();
        if (wasConnected) {
          this.showToast("Disconnected from NetScope Capture Agent.");
        }
      };
    } catch (err) {
      this.agentConnected = false;
      this.updateAgentStatusUI(false);
      if (!options.silent) {
        this.showToast(`Connection failed: ${err.message}`);
      }
    }
  }

  updateAgentStatusUI(connected) {
    const badge = document.getElementById("agentStatusBadge");
    if (badge) {
      if (connected) {
        badge.className = "agent-badge agent-online";
        badge.innerHTML = `<span class="brand-pulse"></span> Live Agent Connected`;
      } else {
        badge.className = "agent-badge agent-offline";
        badge.innerHTML = `● Agent Offline`;
      }
    }
  }

  handleAgentMessage(msg) {
    if (msg.type === "hello") {
      if (Array.isArray(msg.interfaces)) {
        this.populateInterfaces(msg.interfaces);
      }
      if (msg.localGeo) {
        this.localPublicGeo = msg.localGeo;
      }
      this.isCapturing = Boolean(msg.isCapturing);
      this.updateCaptureButtonsUI();

      if (Array.isArray(msg.devices)) {
        this.devices = msg.devices;
        this.renderDeviceManager();
      }
      if (Array.isArray(msg.packets) && msg.packets.length > 0) {
        this.packets = [];
        this.protocolCounts = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, TLS: 0, ICMP: 0, ARP: 0 };
        msg.packets.forEach(p => this.ingestRealPacket(p, { batchMode: true }));
        this.refreshAllViews(true);
      }
    } else if (msg.type === "packet_batch") {
      if (Array.isArray(msg.packets)) {
        msg.packets.forEach(p => this.ingestRealPacket(p, { batchMode: true }));
      }
      if (Array.isArray(msg.devices)) {
        this.devices = msg.devices;
      }
      this.scheduleRefresh(false);
    } else if (msg.type === "status") {
      this.isCapturing = Boolean(msg.isCapturing);
      this.updateCaptureButtonsUI();
      if (Array.isArray(msg.devices)) {
        this.devices = msg.devices;
        this.renderDeviceManager();
      }
      if (!this.isCapturing) {
        this.flushScheduledRefresh();
      }
    } else if (msg.type === "devices") {
      if (Array.isArray(msg.devices)) {
        this.devices = msg.devices;
        this.renderDeviceManager();
      }
      if (msg.toast) this.showToast(msg.toast);
    } else if (msg.type === "local_geo" && msg.localGeo) {
      this.localPublicGeo = msg.localGeo;
      if (this.leafletMap) this.updateGeoIPMap(false);
    } else if (msg.type === "cleared") {
      this.resetLocalBuffers();
    } else if (msg.type === "error" && msg.message) {
      this.showToast(msg.message);
    }
  }

  populateInterfaces(interfaces) {
    const select = document.getElementById("interfaceSelect");
    if (!select) return;
    if (!interfaces.length) {
      select.innerHTML = `<option value="">No Npcap/libpcap interfaces detected</option>`;
      this.currentInterface = "";
      return;
    }

    select.innerHTML = interfaces.map(iface => {
      const ipLabel = iface.ip ? ` [${iface.ip}]` : "";
      return `<option value="${this.escapeHtml(iface.id)}">${this.escapeHtml(iface.name)}${this.escapeHtml(ipLabel)}</option>`;
    }).join("");
    this.currentInterface = select.value;
  }

  updateCaptureButtonsUI() {
    const statusPill = document.getElementById("captureStatus");
    const startBtn = document.getElementById("btnStartCapture");
    const stopBtn = document.getElementById("btnStopCapture");

    if (this.isCapturing) {
      if (statusPill) {
        statusPill.className = "status-pill status-capturing";
        statusPill.innerHTML = `<span class="brand-pulse"></span> Live Sniffing`;
      }
      startBtn?.setAttribute("disabled", "true");
      stopBtn?.removeAttribute("disabled");
    } else {
      if (statusPill) {
        statusPill.className = "status-pill status-stopped";
        statusPill.innerHTML = `● Stopped`;
      }
      startBtn?.removeAttribute("disabled");
      stopBtn?.setAttribute("disabled", "true");
    }
  }

  startCapture() {
    if (!this.agentConnected || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      this.showToast("Capture Agent offline. Start 'python server.py' locally to sniff live hardware traffic, or upload a .pcap/.pcapng file.");
      document.getElementById("agentUrlInput")?.focus();
      return;
    }
    const ifaceId = document.getElementById("interfaceSelect")?.value || this.currentInterface;
    this.ws.send(JSON.stringify({ action: "start_capture", interface: ifaceId }));
  }

  stopCapture() {
    if (!this.agentConnected || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      this.isCapturing = false;
      this.updateCaptureButtonsUI();
      return;
    }
    this.ws.send(JSON.stringify({ action: "stop_capture" }));
  }

  clearCapture() {
    if (this.agentConnected && this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ action: "clear_capture" }));
    }
    this.resetLocalBuffers();
    this.showToast("Packet buffer cleared.");
  }

  resetLocalBuffers() {
    this.packets = [];
    this.filteredPackets = [];
    this.selectedPacketId = null;
    this.packetCounter = 0;
    this.protocolCounts = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, TLS: 0, ICMP: 0, ARP: 0 };
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);
    this.devices = [];

    this.renderPacketTable();
    this.clearDetailAndHex();
    this.updateStatsCounters();
    this.renderTelemetryGraphs();
    this.renderDeviceManager();
    if (this.leafletMap) this.updateGeoIPMap(false);
  }

  // =========================================================
  // INGEST REAL PACKETS (FROM LIVE AGENT OR UPLOADED PCAP)
  // =========================================================
  ingestRealPacket(data, options = {}) {
    if (!data) return;
    const pktId = data.id || ++this.packetCounter;
    if (pktId > this.packetCounter) this.packetCounter = pktId;

    if (data.srcGeo && data.src) this.geoCache[data.src] = data.srcGeo;
    if (data.dstGeo && data.dst) this.geoCache[data.dst] = data.dstGeo;

    const pkt = {
      id: pktId,
      time: data.time || "",
      epoch: data.epoch || String(Date.now() / 1000),
      src: data.src || "N/A",
      dst: data.dst || "N/A",
      sport: data.sport ?? null,
      dport: data.dport ?? null,
      srcMac: data.srcMac || "",
      dstMac: data.dstMac || "",
      flags: data.flags || "",
      proto: data.proto || "N/A",
      len: Number(data.len) || 0,
      info: data.info || "",
      layers: Array.isArray(data.layers) ? data.layers : null,
      payloadText: data.payloadText || null,
      rawHex: typeof data.rawHex === "string" ? data.rawHex : null,
      rawBytes: Array.isArray(data.rawBytes) ? data.rawBytes : null
    };

    this.packets.push(pkt);
    if (this.packets.length > 2500) {
      this.packets = this.packets.slice(-2000);
    }

    if (this.protocolCounts[pkt.proto] !== undefined) {
      this.protocolCounts[pkt.proto]++;
    }

    // Queue live ipwho.is lookup only when backend didn't already provide MaxMind GeoIP
    if (!this.isPrivateIP(pkt.src) && this.geoCache[pkt.src] === undefined) {
      this.resolveGeoIP(pkt.src);
    }
    if (!this.isPrivateIP(pkt.dst) && this.geoCache[pkt.dst] === undefined) {
      this.resolveGeoIP(pkt.dst);
    }

    // If offline from backend (e.g. browser PCAP upload), derive LAN devices directly from real packet headers
    if (!this.agentConnected) {
      this.trackDeviceFromPacket(pkt);
    }

    if (!options.batchMode) {
      this.refreshAllViews(false);
    }
  }

  getPacketBytes(pkt) {
    if (!pkt) return [];
    if (Array.isArray(pkt.rawBytes) && pkt.rawBytes.length > 0) return pkt.rawBytes;
    if (typeof pkt.rawHex === "string" && pkt.rawHex.length >= 2) {
      const arr = [];
      for (let i = 0; i + 1 < pkt.rawHex.length; i += 2) {
        arr.push(parseInt(pkt.rawHex.slice(i, i + 2), 16));
      }
      pkt.rawBytes = arr;
      return arr;
    }
    return [];
  }

  scheduleRefresh(isInitialLoad) {
    if (isInitialLoad) this._pendingInitialFit = true;
    this.updateStatsCounters();
    if (this._renderTimer) return;
    this._renderTimer = setTimeout(() => {
      this._renderTimer = null;
      const fit = this._pendingInitialFit;
      this._pendingInitialFit = false;
      this.refreshAllViews(fit);
    }, 300);
  }

  flushScheduledRefresh() {
    if (this._renderTimer) {
      clearTimeout(this._renderTimer);
      this._renderTimer = null;
    }
    const fit = this._pendingInitialFit;
    this._pendingInitialFit = false;
    this.refreshAllViews(fit);
  }

  refreshAllViews(isInitialLoad) {
    if (!this.currentFilter) {
      this.filteredPackets = this.packets;
    } else {
      const expr = this.currentFilter.trim();
      this.filteredPackets = this.packets.filter(p => this.matchesDisplayFilter(p, expr));
    }

    this.updateStatsCounters();

    const packetsTabActive = document.getElementById("tab-packets")?.classList.contains("active");
    if (packetsTabActive || !this.isCapturing) {
      this.renderPacketTable();
    }

    const graphsTabActive = document.getElementById("tab-graphs")?.classList.contains("active");
    if (graphsTabActive || !this.isCapturing) {
      this.rebuildTelemetryBuckets();
      if (graphsTabActive) this.renderTelemetryGraphs();
    }

    const badge = document.getElementById("devicesTabBadge");
    if (badge) badge.innerText = `${this.devices.length} Detected`;
    if (document.getElementById("tab-devices")?.classList.contains("active") || !this.isCapturing) {
      this.renderDeviceManager();
    }

    if (this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
      const now = Date.now();
      if (!this.isCapturing || isInitialLoad || (now - this._lastMapUpdate) > 1500) {
        this._lastMapUpdate = now;
        this.updateGeoIPMap(isInitialLoad);
      }
    }

    if (!this.selectedPacketId && this.packets.length > 0) {
      this.selectPacket(this.packets[0].id);
    }

    if (this.isCapturing && packetsTabActive) {
      const tableContainer = document.querySelector(".pane-top-packets");
      if (tableContainer) {
        tableContainer.scrollTop = tableContainer.scrollHeight;
      }
    }
  }

  // =========================================================
  // TABS & QUICK FILTERS
  // =========================================================
  syncQuickFilterChips() {
    const norm = this.currentFilter.trim().toLowerCase();
    document.querySelectorAll(".filter-chip").forEach(chip => {
      const chipVal = (chip.getAttribute("data-filter") || "").toLowerCase();
      chip.classList.toggle("active", chipVal === norm);
    });
  }

  initTabs() {
    const tabBtns = document.querySelectorAll(".ws-tab-btn");
    const panels = document.querySelectorAll(".ws-view-panel");

    tabBtns.forEach(btn => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        tabBtns.forEach(b => b.classList.remove("active"));
        panels.forEach(p => p.classList.remove("active"));

        btn.classList.add("active");
        const activePanel = document.getElementById(target);
        if (activePanel) activePanel.classList.add("active");

        if (target === "tab-geoip") {
          setTimeout(() => {
            this.initGeoIPMap();
            if (this.leafletMap) {
              this.leafletMap.invalidateSize();
              this.updateGeoIPMap(true);
            }
          }, 80);
        } else if (target === "tab-graphs") {
          setTimeout(() => this.renderTelemetryGraphs(), 60);
        } else if (target === "tab-devices") {
          this.renderDeviceManager();
        }
      });
    });
  }

  // =========================================================
  // WIRESHARK-STYLE DISPLAY FILTER ENGINE
  // =========================================================
  applyFilter() {
    if (!this.currentFilter) {
      this.filteredPackets = [...this.packets];
    } else {
      const expr = this.currentFilter.trim();
      this.filteredPackets = this.packets.filter(p => this.matchesDisplayFilter(p, expr));
    }

    this.renderPacketTable();
    this.updateStatsCounters();

    if (this.leafletMap) {
      this.updateGeoIPMap(false);
    }
  }

  matchesDisplayFilter(packet, expr) {
    const orBranches = expr.split(/\s*(?:\|\||\bor\b)\s*/i).filter(Boolean);
    return orBranches.some(branch => {
      const andClauses = branch.split(/\s*(?:&&|\band\b)\s*/i).filter(Boolean);
      return andClauses.every(clause => this.evalSingleFilterClause(packet, clause.trim()));
    });
  }

  evalSingleFilterClause(packet, clause) {
    let negate = false;
    if (clause.startsWith("!")) {
      negate = true;
      clause = clause.slice(1).trim();
    } else if (/^not\s+/i.test(clause)) {
      negate = true;
      clause = clause.replace(/^not\s+/i, "").trim();
    }

    const result = this._evalPositiveClause(packet, clause);
    return negate ? !result : result;
  }

  _evalPositiveClause(packet, clause) {
    const lower = clause.toLowerCase();
    const protoList = ["tcp", "udp", "dns", "http", "tls", "icmp", "icmpv6", "arp", "ipv6", "ethernet"];
    if (protoList.includes(lower)) {
      if (lower === "tcp") {
        return ["tcp", "http", "tls"].includes(packet.proto.toLowerCase());
      }
      if (lower === "udp") {
        return ["udp", "dns"].includes(packet.proto.toLowerCase());
      }
      return packet.proto.toLowerCase() === lower;
    }

    const ops = ["==", "!=", ">=", "<=", ">", "<", " contains "];
    let matchedOp = null;
    for (const op of ops) {
      if (op === " contains " ? lower.includes(op) : clause.includes(op)) {
        matchedOp = op;
        break;
      }
    }

    if (matchedOp) {
      const idx = matchedOp === " contains " ? lower.indexOf(matchedOp) : clause.indexOf(matchedOp);
      const field = clause.slice(0, idx).trim().toLowerCase();
      const rawVal = clause.slice(idx + matchedOp.length).trim().replace(/^['"]|['"]$/g, "");
      const valLower = rawVal.toLowerCase();

      const compare = (actual) => {
        if (actual === null || actual === undefined) return false;
        if (matchedOp === " contains ") return String(actual).toLowerCase().includes(valLower);
        const numActual = Number(actual);
        const numTarget = Number(rawVal);
        const bothNumeric = rawVal !== "" && !Number.isNaN(numActual) && !Number.isNaN(numTarget);
        if (bothNumeric) {
          if (matchedOp === "==") return numActual === numTarget;
          if (matchedOp === "!=") return numActual !== numTarget;
          if (matchedOp === ">") return numActual > numTarget;
          if (matchedOp === "<") return numActual < numTarget;
          if (matchedOp === ">=") return numActual >= numTarget;
          if (matchedOp === "<=") return numActual <= numTarget;
        }
        const aStr = String(actual).toLowerCase();
        if (matchedOp === "==") return aStr === valLower;
        if (matchedOp === "!=") return aStr !== valLower;
        if (matchedOp === ">") return aStr > valLower;
        if (matchedOp === "<") return aStr < valLower;
        if (matchedOp === ">=") return aStr >= valLower;
        if (matchedOp === "<=") return aStr <= valLower;
        return false;
      };

      if (field === "ip.addr") {
        if (matchedOp === "!=") return compare(packet.src) && compare(packet.dst);
        return compare(packet.src) || compare(packet.dst);
      }
      if (field === "ip.src" || field === "src") return compare(packet.src);
      if (field === "ip.dst" || field === "dst") return compare(packet.dst);
      if (field === "ip.proto" || field === "proto" || field === "protocol") return compare(packet.proto);
      if (field === "port" || field === "tcp.port" || field === "udp.port") {
        if (matchedOp === "!=") return compare(packet.sport) && compare(packet.dport);
        return compare(packet.sport) || compare(packet.dport);
      }
      if (field === "tcp.srcport" || field === "udp.srcport" || field === "sport") return compare(packet.sport);
      if (field === "tcp.dstport" || field === "udp.dstport" || field === "dport") return compare(packet.dport);
      if (field === "length" || field === "len" || field === "frame.len") return compare(packet.len);
      if (field === "info") return compare(packet.info);
      return false;
    }

    return (
      packet.proto.toLowerCase().includes(lower) ||
      packet.src.toLowerCase().includes(lower) ||
      packet.dst.toLowerCase().includes(lower) ||
      packet.info.toLowerCase().includes(lower) ||
      String(packet.len).includes(lower) ||
      (packet.sport !== null && String(packet.sport).includes(lower)) ||
      (packet.dport !== null && String(packet.dport).includes(lower))
    );
  }

  // =========================================================
  // 3-PANE PACKET INSPECTOR (REAL LAYERS & REAL RAW BYTES)
  // =========================================================
  renderPacketTable() {
    const tbody = document.getElementById("packetTableBody");
    if (!tbody) return;

    if (this.packets.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="7" style="text-align: center; padding: 36px 20px; color: var(--text-muted); white-space: normal;">
            No packets captured yet. Connect the local <strong>NetScope Capture Agent</strong> (<code>python server.py</code>) and click <strong>▶ Start</strong> for real-time NIC traffic, or click <strong>📂 Upload PCAP</strong> to inspect a genuine capture file.
          </td>
        </tr>`;
      return;
    }

    if (this.filteredPackets.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; padding: 28px; color: var(--text-muted);">No packets match the current filter.</td></tr>`;
      return;
    }

    // Render latest 120 matching rows for zero-lag DOM responsiveness
    const slice = this.filteredPackets.slice(-120);
    tbody.innerHTML = slice.map(p => {
      const isSelected = p.id === this.selectedPacketId ? "selected" : "";
      return `
        <tr class="${isSelected}" data-id="${p.id}" onclick="window.netscope.selectPacket(${p.id})">
          <td>${p.id}</td>
          <td>${this.escapeHtml(p.time)}</td>
          <td>${this.escapeHtml(p.src)}</td>
          <td>${this.escapeHtml(p.dst)}</td>
          <td><span class="proto-tag proto-${this.escapeHtml(p.proto)}">${this.escapeHtml(p.proto)}</span></td>
          <td>${p.len}</td>
          <td>${this.escapeHtml(p.info)}</td>
        </tr>
      `;
    }).join("");
  }

  selectPacket(id) {
    this.selectedPacketId = id;
    const packet = this.packets.find(p => p.id === id);
    if (!packet) return;

    document.querySelectorAll("#packetTableBody tr").forEach(row => {
      row.classList.toggle("selected", row.getAttribute("data-id") == id);
    });

    this.renderDetailTree(packet);
    this.renderHexDumpView(packet);
  }

  toggleLayerNode(headerEl) {
    const body = headerEl.nextElementSibling;
    const arrow = headerEl.querySelector(".layer-arrow");
    if (!body) return;
    const isNowHidden = body.classList.toggle("hidden");
    if (arrow) arrow.textContent = isNowHidden ? "▶" : "▼";
  }

  renderDetailTree(packet) {
    const container = document.getElementById("packetDetailTree");
    if (!container) return;

    const frameHtml = `
      <div class="layer-tree-item">
        <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
          <span><span class="layer-arrow">▼</span> Frame ${packet.id}: ${packet.len} bytes on wire (${packet.len * 8} bits)</span>
          <span class="text-muted">Frame</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Arrival Time: ${this.escapeHtml(packet.time)}</div>
          <div class="layer-field">Epoch Time: ${this.escapeHtml(packet.epoch)} seconds</div>
          <div class="layer-field">Frame Length: ${packet.len} bytes (${packet.len * 8} bits)</div>
        </div>
      </div>
    `;

    // Use real Scapy-decoded layers when present
    if (Array.isArray(packet.layers) && packet.layers.length > 0) {
      const scapyHtml = packet.layers.map(layer => {
        const fields = layer.fields && typeof layer.fields === "object"
          ? Object.entries(layer.fields).map(([k, v]) =>
              `<div class="layer-field">${this.escapeHtml(k)}: ${this.escapeHtml(v)}</div>`
            ).join("")
          : "";
        return `
          <div class="layer-tree-item">
            <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
              <span><span class="layer-arrow">▼</span> ${this.escapeHtml(layer.name)}</span>
              <span class="text-muted">${this.escapeHtml(layer.name)}</span>
            </div>
            <div class="layer-children">${fields}</div>
          </div>
        `;
      }).join("");
      container.innerHTML = frameHtml + scapyHtml;
      return;
    }

    // Fallback for browser-parsed binary PCAP frames (only real decoded fields)
    let layersHtml = frameHtml;
    if (packet.srcMac || packet.dstMac) {
      layersHtml += `
        <div class="layer-tree-item">
          <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
            <span><span class="layer-arrow">▼</span> Ethernet II, Src: ${this.escapeHtml(packet.srcMac || "N/A")}, Dst: ${this.escapeHtml(packet.dstMac || "N/A")}</span>
            <span class="text-muted">Ethernet</span>
          </div>
          <div class="layer-children">
            <div class="layer-field">Source MAC: ${this.escapeHtml(packet.srcMac || "N/A")}</div>
            <div class="layer-field">Destination MAC: ${this.escapeHtml(packet.dstMac || "N/A")}</div>
          </div>
        </div>
      `;
    }

    if (packet.proto === "ARP") {
      layersHtml += `
        <div class="layer-tree-item">
          <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
            <span><span class="layer-arrow">▼</span> Address Resolution Protocol (${this.escapeHtml(packet.info)})</span>
            <span class="text-muted">ARP</span>
          </div>
          <div class="layer-children">
            <div class="layer-field">Sender IP: ${this.escapeHtml(packet.src)}</div>
            <div class="layer-field">Target IP: ${this.escapeHtml(packet.dst)}</div>
          </div>
        </div>
      `;
    } else if (packet.src !== "N/A" || packet.dst !== "N/A") {
      const isV6 = packet.src.includes(":") || packet.dst.includes(":");
      layersHtml += `
        <div class="layer-tree-item">
          <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
            <span><span class="layer-arrow">▼</span> Internet Protocol ${isV6 ? "Version 6" : "Version 4"}, Src: ${this.escapeHtml(packet.src)}, Dst: ${this.escapeHtml(packet.dst)}</span>
            <span class="text-muted">${isV6 ? "IPv6" : "IPv4"}</span>
          </div>
          <div class="layer-children">
            <div class="layer-field">Source Address: ${this.escapeHtml(packet.src)}</div>
            <div class="layer-field">Destination Address: ${this.escapeHtml(packet.dst)}</div>
          </div>
        </div>
      `;
    }

    if (packet.sport !== null || packet.dport !== null) {
      const tProto = ["UDP", "DNS"].includes(packet.proto) ? "UDP" : "TCP";
      layersHtml += `
        <div class="layer-tree-item">
          <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
            <span><span class="layer-arrow">▼</span> ${tProto}, Src Port: ${packet.sport ?? "N/A"}, Dst Port: ${packet.dport ?? "N/A"}</span>
            <span class="text-muted">${tProto}</span>
          </div>
          <div class="layer-children">
            <div class="layer-field">Source Port: ${packet.sport ?? "N/A"}</div>
            <div class="layer-field">Destination Port: ${packet.dport ?? "N/A"}</div>
            ${packet.flags ? `<div class="layer-field">Flags: ${this.escapeHtml(packet.flags)}</div>` : ""}
          </div>
        </div>
      `;
    }

    container.innerHTML = layersHtml;
  }

  renderHexDumpView(packet) {
    const container = document.getElementById("packetHexDump");
    if (!container) return;

    const bytes = this.getPacketBytes(packet);
    if (bytes.length === 0) {
      container.innerHTML = `<div class="text-muted" style="padding: 16px;">No raw byte payload present in this record.</div>`;
      return;
    }

    let rowsHtml = "";
    for (let offset = 0; offset < bytes.length; offset += 16) {
      const slice = bytes.slice(offset, offset + 16);
      const offsetHex = offset.toString(16).padStart(4, "0");
      const hexPart = slice.map(b => b.toString(16).padStart(2, "0")).join(" ");
      const asciiPart = slice.map(b => (b >= 32 && b <= 126 ? this.escapeHtml(String.fromCharCode(b)) : ".")).join("");

      rowsHtml += `
        <tr>
          <td class="offset">${offsetHex}</td>
          <td class="hex-bytes">${hexPart.padEnd(48, " ")}</td>
          <td class="ascii-chars">${asciiPart}</td>
        </tr>
      `;
    }

    container.innerHTML = `<table class="hex-dump-table">${rowsHtml}</table>`;
  }

  clearDetailAndHex() {
    const detail = document.getElementById("packetDetailTree");
    if (detail) detail.innerHTML = `<div class="text-muted" style="padding: 16px;">Select a packet above to inspect deep protocol layers.</div>`;
    const hex = document.getElementById("packetHexDump");
    if (hex) hex.innerHTML = `<div class="text-muted" style="padding: 16px;">Hexadecimal and ASCII representation will appear here.</div>`;
  }

  updateStatsCounters() {
    const counterBadge = document.getElementById("totalPacketsCounter");
    if (counterBadge) counterBadge.innerText = this.packets.length;

    const visibleBadge = document.getElementById("visiblePacketsCounter");
    if (visibleBadge) visibleBadge.innerText = this.filteredPackets.length;
  }

  // =========================================================
  // REAL I/O PERFORMANCE GRAPHS (EPOCH BUCKETED)
  // =========================================================
  rebuildTelemetryBuckets() {
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);

    if (this.packets.length === 0) return;

    let maxSec = 0;
    const perSecBytes = new Map();
    const perSecPkts = new Map();

    for (const pkt of this.packets) {
      const sec = Math.floor(Number(pkt.epoch) || 0);
      if (sec <= 0) continue;
      if (sec > maxSec) maxSec = sec;
      perSecBytes.set(sec, (perSecBytes.get(sec) || 0) + (pkt.len || 0));
      perSecPkts.set(sec, (perSecPkts.get(sec) || 0) + 1);
    }

    if (maxSec === 0) return;

    const startSec = maxSec - 29;
    for (let i = 0; i < 30; i++) {
      const s = startSec + i;
      this.throughputHistory[i] = Number(((perSecBytes.get(s) || 0) / 1024).toFixed(2));
      this.ppsHistory[i] = perSecPkts.get(s) || 0;
    }
  }

  initIOGraphs() {
    this.renderTelemetryGraphs();
  }

  renderTelemetryGraphs() {
    const canvas = document.getElementById("ioGraphCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const parentW = canvas.parentElement ? canvas.parentElement.clientWidth - 40 : 600;
    const w = (canvas.width = parentW > 100 ? parentW : 600);
    const h = (canvas.height = 250);

    ctx.fillStyle = "#090e18";
    ctx.fillRect(0, 0, w, h);

    const padLeft = 48;
    const padRight = 44;
    const padTop = 20;
    const padBottom = 28;
    const plotW = Math.max(50, w - padLeft - padRight);
    const plotH = Math.max(50, h - padTop - padBottom);

    const maxKB = Math.max(...this.throughputHistory, 1);
    const maxPPS = Math.max(...this.ppsHistory, 1);

    ctx.strokeStyle = "rgba(45, 60, 90, 0.35)";
    ctx.lineWidth = 1;
    ctx.font = "11px JetBrains Mono, monospace";
    for (let step = 0; step <= 4; step++) {
      const y = padTop + (plotH * step) / 4;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(w - padRight, y);
      ctx.stroke();

      const kbVal = (maxKB * (1 - step / 4)).toFixed(1);
      ctx.fillStyle = "#67e8f9";
      ctx.textAlign = "right";
      ctx.fillText(kbVal, padLeft - 6, y + 4);

      const ppsVal = Math.round(maxPPS * (1 - step / 4));
      ctx.fillStyle = "#c4b5fd";
      ctx.textAlign = "left";
      ctx.fillText(String(ppsVal), w - padRight + 6, y + 4);
    }

    ctx.fillStyle = "#64748b";
    ctx.textAlign = "center";
    ctx.fillText("-30s", padLeft, h - 8);
    ctx.fillText("-15s", padLeft + plotW / 2, h - 8);
    ctx.fillText("Latest", w - padRight, h - 8);

    const stepX = plotW / (this.throughputHistory.length - 1);

    ctx.beginPath();
    ctx.strokeStyle = "#00f0ff";
    ctx.lineWidth = 2.5;
    this.throughputHistory.forEach((val, i) => {
      const x = padLeft + i * stepX;
      const y = padTop + plotH - (val / maxKB) * plotH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    ctx.lineTo(padLeft + (this.throughputHistory.length - 1) * stepX, padTop + plotH);
    ctx.lineTo(padLeft, padTop + plotH);
    ctx.closePath();
    ctx.fillStyle = "rgba(0, 240, 255, 0.09)";
    ctx.fill();

    ctx.beginPath();
    ctx.strokeStyle = "#a78bfa";
    ctx.lineWidth = 2;
    this.ppsHistory.forEach((val, i) => {
      const x = padLeft + i * stepX;
      const y = padTop + plotH - (val / maxPPS) * plotH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    const latestKB = this.throughputHistory[this.throughputHistory.length - 1] || 0;
    const latestPPS = this.ppsHistory[this.ppsHistory.length - 1] || 0;
    const summaryEl = document.getElementById("ioGraphStatsSummary");
    if (summaryEl) {
      summaryEl.innerText = `${latestKB.toFixed(1)} KB/s • ${latestPPS} PPS`;
    }

    this.renderProtocolBreakdown();
  }

  renderProtocolBreakdown() {
    const container = document.getElementById("protocolDistributionBars");
    if (!container) return;

    const total = Object.values(this.protocolCounts).reduce((a, b) => a + b, 0) || 1;
    const colors = {
      TCP: "var(--proto-tcp)",
      UDP: "var(--proto-udp)",
      DNS: "var(--proto-dns)",
      HTTP: "var(--proto-http)",
      TLS: "var(--accent-cyan)",
      ICMP: "var(--proto-icmp)",
      ARP: "var(--proto-arp)"
    };

    let html = "";
    for (const [proto, count] of Object.entries(this.protocolCounts)) {
      const pct = this.packets.length ? Math.round((count / total) * 100) : 0;
      html += `
        <div style="margin-bottom: 12px;">
          <div style="display: flex; justify-content: space-between; font-size: 0.8rem; margin-bottom: 4px;">
            <span style="font-weight: 700; color: ${colors[proto]};">${proto}</span>
            <span class="text-muted">${count} pkts (${pct}%)</span>
          </div>
          <div style="background: rgba(255,255,255,0.06); height: 6px; border-radius: 4px; overflow: hidden;">
            <div style="width: ${pct}%; background: ${colors[proto]}; height: 100%; transition: width 0.25s;"></div>
          </div>
        </div>
      `;
    }
    container.innerHTML = html;
  }

  // =========================================================
  // REAL GEOIP MAP (MAXMIND GEOLITE2 + LIVE IPWHO.IS)
  // =========================================================
  isPrivateIP(ip) {
    if (!ip || ip === "N/A") return true;
    const lower = ip.toLowerCase();
    if (lower === "localhost" || lower === "::1" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("ff")) {
      return true;
    }
    if (ip.includes(":")) return false; // Public IPv6
    const parts = ip.split(".");
    if (parts.length !== 4) return true;
    const [a, b] = parts.map(Number);
    if (Number.isNaN(a) || Number.isNaN(b)) return true;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a >= 224) return true;
    return false;
  }

  async resolveLocalPublicGeo() {
    if (this.localPublicGeo) return;
    try {
      const resp = await fetch("https://ipwho.is/");
      if (!resp.ok) return;
      const data = await resp.json();
      if (data && data.success && typeof data.latitude === "number" && typeof data.longitude === "number") {
        this.localPublicGeo = {
          ip: data.ip,
          lat: data.latitude,
          lng: data.longitude,
          city: data.city ? `${data.city}, ${data.country_code || ""}` : (data.country || "Local Host"),
          country: data.country || "",
          org: (data.connection && (data.connection.isp || data.connection.org)) || "Local ISP"
        };
        if (this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
          this.updateGeoIPMap(false);
        }
      }
    } catch (_) {
      // Remain null if offline; never invent fake coordinates
    }
  }

  getGeoCoordsForIP(ip) {
    if (!ip || ip === "N/A") return null;

    if (this.isPrivateIP(ip)) {
      if (!this.localPublicGeo) return null;
      return {
        lat: this.localPublicGeo.lat,
        lng: this.localPublicGeo.lng,
        city: `${this.localPublicGeo.city} (LAN)`,
        country: this.localPublicGeo.country,
        org: this.localPublicGeo.org,
        isPrivate: true
      };
    }

    return this.geoCache[ip] || null;
  }

  async resolveGeoIP(ip) {
    if (!ip || this.isPrivateIP(ip) || this.geoCache[ip] !== undefined || this.pendingGeoLookups.has(ip)) return;
    if (this.pendingGeoLookups.size > 20) return;
    this.pendingGeoLookups.add(ip);

    try {
      let resolved = null;
      if (this.agentConnected) {
        const resp = await fetch(`${this.getAgentHttpBase()}/api/geoip/${encodeURIComponent(ip)}`);
        if (resp.ok) {
          const d = await resp.json();
          if (d && d.geo) resolved = d.geo;
        }
      }
      if (!resolved) {
        const resp = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
        if (resp.ok) {
          const data = await resp.json();
          if (data && data.success && typeof data.latitude === "number" && typeof data.longitude === "number") {
            resolved = {
              lat: data.latitude,
              lng: data.longitude,
              city: data.city ? `${data.city}, ${data.country_code || ""}` : (data.country || "Unknown"),
              country: data.country || "Unknown",
              org: (data.connection && (data.connection.org || data.connection.isp)) || "Public ASN"
            };
          }
        }
      }
      this.geoCache[ip] = resolved;
      if (resolved && this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
        this.updateGeoIPMap(false);
      }
    } catch (_) {
      this.geoCache[ip] = null;
    } finally {
      this.pendingGeoLookups.delete(ip);
    }
  }

  initGeoIPMap() {
    if (this.leafletMap) return;
    const mapElement = document.getElementById("geoipMap");
    if (!mapElement || typeof L === "undefined") return;

    this.leafletMap = L.map("geoipMap", {
      center: [20, 0],
      zoom: 2,
      minZoom: 2,
      maxZoom: 12
    });

    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> | NetScope GeoIP',
      maxZoom: 19
    }).addTo(this.leafletMap);

    this.mapLayerGroup = L.layerGroup().addTo(this.leafletMap);
    this.updateGeoIPMap(true);
  }

  updateGeoIPMap(fitBounds = false) {
    if (!this.leafletMap || !this.mapLayerGroup) return;

    this.mapLayerGroup.clearLayers();
    this.mapMarkersByIp.clear();

    const packetsToMap = this.currentFilter ? this.filteredPackets : this.packets;
    const ipStats = new Map();
    const flows = new Map();

    const ensureIpStat = (ip) => {
      if (!ipStats.has(ip)) {
        ipStats.set(ip, {
          ip,
          isSrc: false,
          isDst: false,
          sentPkts: 0,
          recvPkts: 0,
          bytes: 0,
          protocols: new Set(),
          geo: this.getGeoCoordsForIP(ip)
        });
      }
      return ipStats.get(ip);
    };

    for (const pkt of packetsToMap) {
      if (!pkt.src || !pkt.dst || pkt.src === "N/A" || pkt.dst === "N/A") continue;

      const sStat = ensureIpStat(pkt.src);
      sStat.isSrc = true;
      sStat.sentPkts++;
      sStat.bytes += pkt.len;
      sStat.protocols.add(pkt.proto);

      const dStat = ensureIpStat(pkt.dst);
      dStat.isDst = true;
      dStat.recvPkts++;
      dStat.bytes += pkt.len;
      dStat.protocols.add(pkt.proto);

      const flowKey = `${pkt.src}->${pkt.dst}`;
      if (!flows.has(flowKey)) {
        flows.set(flowKey, { src: pkt.src, dst: pkt.dst, count: 0, bytes: 0, protocols: new Set() });
      }
      const f = flows.get(flowKey);
      f.count++;
      f.bytes += pkt.len;
      f.protocols.add(pkt.proto);
    }

    const visibleNodes = [];
    let srcCount = 0;
    let dstCount = 0;
    let unresolvedCount = 0;

    for (const stat of ipStats.values()) {
      const include =
        this.mapFilterMode === "both" ||
        (this.mapFilterMode === "src" && stat.isSrc) ||
        (this.mapFilterMode === "dst" && stat.isDst);

      if (!include) continue;
      if (stat.isSrc) srcCount++;
      if (stat.isDst) dstCount++;

      if (!stat.geo) {
        unresolvedCount++;
        continue;
      }
      visibleNodes.push(stat);
    }

    let visibleFlowsCount = 0;
    if (this.mapShowFlows) {
      for (const flow of flows.values()) {
        const sStat = ipStats.get(flow.src);
        const dStat = ipStats.get(flow.dst);
        if (!sStat?.geo || !dStat?.geo) continue;
        if (sStat.geo.lat === dStat.geo.lat && sStat.geo.lng === dStat.geo.lng) continue;

        visibleFlowsCount++;
        const line = L.polyline(
          [[sStat.geo.lat, sStat.geo.lng], [dStat.geo.lat, dStat.geo.lng]],
          { color: "#00f0ff", weight: Math.min(4, 1.5 + Math.log2(flow.count + 1) * 0.6), opacity: 0.6, dashArray: "5, 6" }
        );
        line.bindPopup(`
          <div style="font-family: sans-serif; color: #111; min-width: 190px;">
            <div style="font-weight: 700; color: #0284c7; margin-bottom: 4px;">Traffic Flow</div>
            <div><strong>Src IP:</strong> ${this.escapeHtml(flow.src)}</div>
            <div><strong>Dst IP:</strong> ${this.escapeHtml(flow.dst)}</div>
            <div><strong>Packets:</strong> ${flow.count} (${(flow.bytes / 1024).toFixed(2)} KB)</div>
            <div><strong>Protocols:</strong> ${Array.from(flow.protocols).join(", ")}</div>
          </div>
        `);
        line.addTo(this.mapLayerGroup);
      }
    }

    const boundsLatLngs = [];
    for (const stat of visibleNodes) {
      const geo = stat.geo;
      const role = stat.isSrc && stat.isDst ? "both" : (stat.isSrc ? "src" : "dst");
      const roleLabel = role === "both" ? "Source & Destination IP" : (role === "src" ? "Source IP" : "Destination IP");
      const pinColor = role === "both" ? "#10b981" : (role === "src" ? "#3b82f6" : "#f59e0b");

      const customIcon = L.divIcon({
        className: "custom-map-pin",
        html: `<div style="width: 14px; height: 14px; background: ${pinColor}; border-radius: 50%; box-shadow: 0 0 12px ${pinColor}; border: 2px solid #fff;"></div>`,
        iconSize: [14, 14],
        iconAnchor: [7, 7]
      });

      const marker = L.marker([geo.lat, geo.lng], { icon: customIcon });
      marker.bindPopup(`
        <div style="font-family: sans-serif; color: #111; min-width: 210px;">
          <h4 style="margin: 0 0 4px 0; color: #0284c7;">${this.escapeHtml(stat.ip)}</h4>
          <p style="margin: 2px 0;"><strong>Role:</strong> <span style="color: ${pinColor}; font-weight: 700;">${roleLabel}</span></p>
          <p style="margin: 2px 0;"><strong>Location:</strong> ${this.escapeHtml(geo.city)}${geo.country ? ` (${this.escapeHtml(geo.country)})` : ""}</p>
          <p style="margin: 2px 0;"><strong>Source:</strong> ${this.escapeHtml(geo.org)}</p>
          <p style="margin: 2px 0;"><strong>Packets:</strong> ${stat.sentPkts} sent / ${stat.recvPkts} recv</p>
          <p style="margin: 2px 0;"><strong>Protocols:</strong> ${Array.from(stat.protocols).join(", ")}</p>
        </div>
      `);
      marker.addTo(this.mapLayerGroup);
      this.mapMarkersByIp.set(stat.ip, marker);
      boundsLatLngs.push([geo.lat, geo.lng]);
    }

    const setTxt = (id, txt) => { const el = document.getElementById(id); if (el) el.innerText = txt; };
    setTxt("mapTotalIpsCount", `${visibleNodes.length} IPs`);
    setTxt("mapSrcIpsCount", String(srcCount));
    setTxt("mapDstIpsCount", String(dstCount));
    setTxt("mapFlowCount", String(visibleFlowsCount));
    setTxt("mapUnresolvedCount", String(unresolvedCount));
    setTxt("mapTabBadge", `${visibleNodes.length} IPs`);

    const dirEl = document.getElementById("mapIpDirectoryList");
    if (dirEl) {
      if (visibleNodes.length === 0) {
        dirEl.innerHTML = `<div class="text-muted" style="font-size: 0.75rem; padding: 6px 0;">No geolocated IPs yet. Capture live traffic or upload a PCAP.</div>`;
      } else {
        visibleNodes.sort((a, b) => (b.sentPkts + b.recvPkts) - (a.sentPkts + a.recvPkts));
        dirEl.innerHTML = visibleNodes.map(stat => {
          const role = stat.isSrc && stat.isDst ? "both" : (stat.isSrc ? "src" : "dst");
          const roleText = role === "both" ? "SRC+DST" : role.toUpperCase();
          return `
            <div class="map-ip-item" onclick="window.netscope.focusMapIp('${this.escapeHtml(stat.ip)}')">
              <div style="overflow: hidden; text-overflow: ellipsis;">
                <div style="font-weight: 700; font-family: monospace; color: var(--text-primary);">${this.escapeHtml(stat.ip)}</div>
                <div style="font-size: 0.68rem; color: var(--text-muted);">${this.escapeHtml(stat.geo.city)}</div>
              </div>
              <span class="map-ip-role-badge role-${role}">${roleText}</span>
            </div>
          `;
        }).join("");
      }
    }

    if (fitBounds && boundsLatLngs.length > 0) {
      this.fitMapBounds();
    }
  }

  focusMapIp(ip) {
    const marker = this.mapMarkersByIp.get(ip);
    if (marker && this.leafletMap) {
      this.leafletMap.setView(marker.getLatLng(), 5, { animate: true });
      marker.openPopup();
    }
  }

  fitMapBounds() {
    if (!this.leafletMap || this.mapMarkersByIp.size === 0) return;
    const coords = Array.from(this.mapMarkersByIp.values()).map(m => m.getLatLng());
    const bounds = L.latLngBounds(coords);
    this.leafletMap.fitBounds(bounds, { padding: [40, 40], maxZoom: 6 });
  }

  // =========================================================
  // DEVICE MANAGER (REAL LAN ARP / TRAFFIC DISCOVERY)
  // =========================================================
  isValidUnicastMac(mac) {
    if (!mac) return false;
    const m = mac.toLowerCase().trim();
    if (m === "ff:ff:ff:ff:ff:ff" || m === "00:00:00:00:00:00") return false;
    if (m.startsWith("01:00:5e:") || m.startsWith("33:33:") || m.startsWith("01:80:c2:")) return false;
    return true;
  }

  trackDeviceFromPacket(pkt) {
    const endpoints = [
      { ip: pkt.src, mac: pkt.srcMac },
      { ip: pkt.dst, mac: pkt.dstMac }
    ];
    for (const ep of endpoints) {
      if (!ep.ip || !this.isPrivateIP(ep.ip) || ep.ip === "127.0.0.1" || ep.ip === "0.0.0.0" || ep.ip.endsWith(".255") || ep.ip === "N/A") continue;
      if (!this.isValidUnicastMac(ep.mac)) continue;

      let existing = this.devices.find(d => d.mac === ep.mac);
      if (existing) {
        existing.ip = ep.ip;
        existing.packets++;
        existing.lastSeen = pkt.time || "Just now";
      } else {
        this.devices.push({
          ip: ep.ip,
          mac: ep.mac,
          vendor: "OUI Lookup via Agent",
          hostname: "",
          trusted: false,
          packets: 1,
          lastSeen: pkt.time || "Just now"
        });
      }
    }
  }

  renderDeviceManager() {
    const badge = document.getElementById("devicesTabBadge");
    if (badge) badge.innerText = `${this.devices.length} Detected`;

    const tbody = document.getElementById("devicesTableBody");
    if (!tbody) return;

    if (this.devices.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; padding: 28px; color: var(--text-muted);">No LAN devices observed yet. Capture live traffic, click Rescan Subnet with the Agent connected, or upload a PCAP.</td></tr>`;
      return;
    }

    tbody.innerHTML = this.devices.map((d, index) => {
      const trustClass = d.trusted ? "trusted-yes" : "trusted-no";
      const trustText = d.trusted ? "Known / Trusted" : "New / Untrusted";
      const btnAction = d.trusted ? "Trusted" : "Mark Trusted";

      return `
        <tr>
          <td><strong>${this.escapeHtml(d.ip)}</strong></td>
          <td><code>${this.escapeHtml(d.mac)}</code></td>
          <td>${this.escapeHtml(d.vendor || "Unknown")}</td>
          <td>${this.escapeHtml(d.hostname || "—")}</td>
          <td><span class="device-trust-badge ${trustClass}">${trustText}</span></td>
          <td>${d.packets} pkts</td>
          <td>${this.escapeHtml(d.lastSeen)}</td>
          <td>
            <button class="btn btn-outline btn-sm" ${d.trusted ? "disabled" : ""} onclick="window.netscope.toggleDeviceTrust(${index})">
              ${btnAction}
            </button>
          </td>
        </tr>
      `;
    }).join("");
  }

  toggleDeviceTrust(index) {
    const dev = this.devices[index];
    if (!dev || dev.trusted) return;

    if (this.agentConnected && this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ action: "trust_device", mac: dev.mac }));
    }
    dev.trusted = true;
    this.renderDeviceManager();
    this.showToast(`Marked ${dev.mac} (${dev.ip}) as Trusted in known_devices.json`);
  }

  rescanDevices() {
    if (this.agentConnected && this.ws && this.ws.readyState === WebSocket.OPEN) {
      const ifaceId = document.getElementById("interfaceSelect")?.value || this.currentInterface;
      this.ws.send(JSON.stringify({ action: "rescan_arp", interface: ifaceId }));
      this.showToast("Running real ARP subnet scan...");
      return;
    }

    this.devices = [];
    this.packets.forEach(p => this.trackDeviceFromPacket(p));
    this.renderDeviceManager();
    this.showToast(`Scanned loaded packets: ${this.devices.length} LAN devices found.`);
  }

  // =========================================================
  // FOLLOW TCP / CONVERSATION STREAM (100% REAL PACKETS)
  // =========================================================
  openFollowStreamModal() {
    const modal = document.getElementById("streamModal");
    if (!modal) return;
    modal.classList.add("active");

    const selected = this.packets.find(p => p.id === this.selectedPacketId) || this.filteredPackets[0] || this.packets[0];
    if (!selected) {
      this.activeStreamPackets = [];
      this.renderStreamContent();
      return;
    }

    this.activeStreamPackets = this.packets.filter(p => {
      const samePair =
        (p.src === selected.src && p.dst === selected.dst) ||
        (p.src === selected.dst && p.dst === selected.src);
      if (!samePair) return false;
      if (selected.sport && selected.dport && p.sport && p.dport) {
        return (
          (p.sport === selected.sport && p.dport === selected.dport) ||
          (p.sport === selected.dport && p.dport === selected.sport)
        );
      }
      return p.proto === selected.proto;
    });

    this.streamClientIp = selected.src;
    const titleEl = document.getElementById("streamModalTitle");
    if (titleEl) {
      const portInfo = selected.sport && selected.dport ? ` (${selected.sport} ⇄ ${selected.dport})` : "";
      titleEl.innerText = `Follow ${selected.proto} Stream: ${selected.src} ⇄ ${selected.dst}${portInfo}`;
    }

    this.renderStreamContent();
  }

  setStreamViewMode(mode) {
    this.streamViewMode = mode;
    const btnAscii = document.getElementById("btnStreamAscii");
    const btnHex = document.getElementById("btnStreamHex");
    if (btnAscii && btnHex) {
      btnAscii.className = mode === "ascii" ? "btn btn-primary btn-sm" : "btn btn-outline btn-sm";
      btnHex.className = mode === "hex" ? "btn btn-primary btn-sm" : "btn btn-outline btn-sm";
    }
    this.renderStreamContent();
  }

  renderStreamContent() {
    const streamContent = document.getElementById("streamModalContent");
    const statsEl = document.getElementById("streamModalStats");
    if (!streamContent) return;

    if (!this.activeStreamPackets.length) {
      if (statsEl) statsEl.innerText = "No packets selected.";
      streamContent.innerHTML = `<div class="text-muted">Capture or upload packets and select one to inspect its stream.</div>`;
      return;
    }

    const totalBytes = this.activeStreamPackets.reduce((acc, p) => acc + p.len, 0);
    if (statsEl) {
      statsEl.innerHTML = `${this.activeStreamPackets.length} packet(s) &bull; ${totalBytes} bytes &bull; (<span style="color: #f87171;">Initiator: ${this.escapeHtml(this.streamClientIp)}</span> &bull; <span style="color: #60a5fa;">Peer</span>)`;
    }

    streamContent.innerHTML = this.activeStreamPackets.map(pkt => {
      const isClient = pkt.src === this.streamClientIp;
      const cls = isClient ? "stream-client" : "stream-server";
      const dirLabel = `[#${pkt.id} ${pkt.time}] ${pkt.src}${pkt.sport ? ":" + pkt.sport : ""} -> ${pkt.dst}${pkt.dport ? ":" + pkt.dport : ""} (${pkt.proto}, ${pkt.len}B)`;

      let body = "";
      if (this.streamViewMode === "hex") {
        const bytes = this.getPacketBytes(pkt);
        const lines = [];
        for (let i = 0; i < bytes.length; i += 16) {
          const slice = bytes.slice(i, i + 16);
          const hex = slice.map(b => b.toString(16).padStart(2, "0")).join(" ").padEnd(48, " ");
          const asc = slice.map(b => (b >= 32 && b <= 126 ? this.escapeHtml(String.fromCharCode(b)) : ".")).join("");
          lines.push(`${i.toString(16).padStart(4, "0")}  ${hex}  ${asc}`);
        }
        body = lines.join("<br>") || "(no raw bytes)";
      } else {
        const decoded = pkt.payloadText || pkt.info;
        body = this.escapeHtml(decoded).replace(/\r?\n/g, "<br>");
      }

      return `<div class="${cls}" style="margin-bottom: 12px;"><strong>${this.escapeHtml(dirLabel)}</strong><br>${body}</div>`;
    }).join("");
  }

  closeFollowStreamModal() {
    document.getElementById("streamModal")?.classList.remove("active");
  }

  // =========================================================
  // REAL BINARY PCAP / PCAPNG / JSON PARSER & UPLOAD
  // =========================================================
  async handleFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    this.showToast(`Parsing capture file: ${file.name}...`);

    try {
      const lowerName = file.name.toLowerCase();

      // If connected to real Scapy backend and file is .pcap/.pcapng/.cap, use full Scapy + GeoLite2 decoder
      if (this.agentConnected && !lowerName.endsWith(".json")) {
        const formData = new FormData();
        formData.append("file", file);
        const resp = await fetch(`${this.getAgentHttpBase()}/api/upload/pcap`, {
          method: "POST",
          body: formData
        });
        if (!resp.ok) {
          const errJson = await resp.json().catch(() => ({}));
          throw new Error(errJson.error || `Server error (${resp.status})`);
        }
        const data = await resp.json();
        this.resetLocalBuffers();
        if (data.localGeo) this.localPublicGeo = data.localGeo;
        if (Array.isArray(data.devices)) this.devices = data.devices;
        (data.packets || []).forEach(p => this.ingestRealPacket(p, { batchMode: true }));
        this.refreshAllViews(true);
        this.showToast(`Decoded ${data.count} real packets from ${file.name} via Scapy + GeoLite2!`);
        return;
      }

      // Otherwise parse directly in-browser
      const buffer = await file.arrayBuffer();
      let parsedList = [];

      if (lowerName.endsWith(".json")) {
        const text = new TextDecoder().decode(buffer);
        const json = JSON.parse(text);
        if (Array.isArray(json)) parsedList = json;
        else if (Array.isArray(json.packets)) parsedList = json.packets;
        else throw new Error("JSON must contain an array of packet objects.");
      } else {
        parsedList = this.parseBinaryCapture(buffer);
      }

      if (parsedList.length === 0) {
        throw new Error("No valid packets found in file.");
      }

      this.stopCapture();
      this.resetLocalBuffers();
      const limit = Math.min(parsedList.length, 5000);
      for (let i = 0; i < limit; i++) {
        this.ingestRealPacket(parsedList[i], { batchMode: true });
      }
      this.refreshAllViews(true);
      this.showToast(`Imported ${limit} real packets from ${file.name}!`);
    } catch (err) {
      this.showToast(`Error parsing file: ${err.message}`);
    } finally {
      event.target.value = "";
    }
  }

  parseBinaryCapture(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    if (view.byteLength < 24) throw new Error("File is too small to be a valid PCAP.");

    const magicBE = view.getUint32(0, false);
    const magicLE = view.getUint32(0, true);

    if (magicBE === 0x0a0d0d0a) {
      return this.parsePcapNg(view);
    }

    let littleEndian = null;
    let nanoRes = false;
    if (magicLE === 0xa1b2c3d4) { littleEndian = true; }
    else if (magicBE === 0xa1b2c3d4) { littleEndian = false; }
    else if (magicLE === 0xa1b23c4d) { littleEndian = true; nanoRes = true; }
    else if (magicBE === 0xa1b23c4d) { littleEndian = false; nanoRes = true; }
    else {
      throw new Error("Unrecognized PCAP magic header. Supports .pcap, .pcapng, and .json.");
    }

    const linkType = view.getUint32(20, littleEndian);
    let offset = 24;
    const packets = [];

    while (offset + 16 <= view.byteLength && packets.length < 5000) {
      const tsSec = view.getUint32(offset, littleEndian);
      const tsSub = view.getUint32(offset + 4, littleEndian);
      const inclLen = view.getUint32(offset + 8, littleEndian);
      const origLen = view.getUint32(offset + 12, littleEndian);
      offset += 16;

      if (offset + inclLen > view.byteLength) break;
      const pktBytes = new Uint8Array(arrayBuffer, offset, inclLen);
      offset += inclLen;

      const ms = nanoRes ? Math.floor(tsSub / 1e6) : Math.floor(tsSub / 1000);
      const d = new Date(tsSec * 1000);
      const timeStr = d.toTimeString().split(" ")[0] + "." + String(ms).padStart(3, "0");

      const decoded = this.decodeLinkFrame(pktBytes, linkType, origLen, timeStr, tsSec + (ms / 1000));
      if (decoded) packets.push(decoded);
    }

    return packets;
  }

  parsePcapNg(view) {
    const packets = [];
    let offset = 0;
    let linkType = 1;

    while (offset + 12 <= view.byteLength && packets.length < 5000) {
      const blockType = view.getUint32(offset, true);
      const blockLen = view.getUint32(offset + 4, true);
      if (blockLen < 12 || offset + blockLen > view.byteLength) break;

      if (blockType === 0x00000001 && offset + 12 <= view.byteLength) {
        linkType = view.getUint16(offset + 8, true);
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        const tsHigh = view.getUint32(offset + 12, true);
        const tsLow = view.getUint32(offset + 16, true);
        const capLen = view.getUint32(offset + 20, true);
        const origLen = view.getUint32(offset + 24, true);
        const dataStart = offset + 28;
        const tsMicros = tsHigh * 4294967296 + tsLow;
        const tsSec = tsMicros / 1e6;
        const d = new Date(tsSec * 1000);
        const timeStr = d.toTimeString().split(" ")[0] + "." + String(Math.floor((tsMicros % 1e6) / 1000)).padStart(3, "0");

        if (dataStart + capLen <= offset + blockLen) {
          const pktBytes = new Uint8Array(view.buffer, view.byteOffset + dataStart, capLen);
          const decoded = this.decodeLinkFrame(pktBytes, linkType, origLen, timeStr, tsSec);
          if (decoded) packets.push(decoded);
        }
      }
      offset += blockLen;
    }

    return packets;
  }

  decodeLinkFrame(bytes, linkType, origLen, timeStr = null, epoch = null) {
    let ipOffset = 0;
    let etherType = 0x0800;
    let srcMac = "";
    let dstMac = "";

    if (linkType === 0) {
      if (bytes.length < 4) return null;
      const af = bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24);
      etherType = af === 2 ? 0x0800 : 0x86dd;
      ipOffset = 4;
    } else if (linkType === 1) {
      if (bytes.length < 14) return null;
      dstMac = Array.from(bytes.slice(0, 6)).map(b => b.toString(16).padStart(2, "0")).join(":");
      srcMac = Array.from(bytes.slice(6, 12)).map(b => b.toString(16).padStart(2, "0")).join(":");
      etherType = (bytes[12] << 8) | bytes[13];
      ipOffset = 14;
      if (etherType === 0x8100 && bytes.length >= 18) {
        etherType = (bytes[16] << 8) | bytes[17];
        ipOffset = 18;
      }
    } else if (linkType === 113) {
      if (bytes.length < 16) return null;
      etherType = (bytes[14] << 8) | bytes[15];
      ipOffset = 16;
    } else if (linkType === 101 || linkType === 12) {
      const ver = bytes[0] >> 4;
      etherType = ver === 6 ? 0x86dd : 0x0800;
      ipOffset = 0;
    }

    const base = {
      time: timeStr || new Date().toTimeString().split(" ")[0],
      epoch: epoch ? epoch.toFixed(6) : (Date.now() / 1000).toFixed(6),
      srcMac,
      dstMac,
      len: origLen || bytes.length,
      rawBytes: Array.from(bytes.slice(0, 512))
    };

    if (etherType === 0x0806 && bytes.length >= ipOffset + 28) {
      const op = (bytes[ipOffset + 6] << 8) | bytes[ipOffset + 7];
      const senderMac = Array.from(bytes.slice(ipOffset + 8, ipOffset + 14)).map(b => b.toString(16).padStart(2, "0")).join(":");
      const senderIp = `${bytes[ipOffset + 14]}.${bytes[ipOffset + 15]}.${bytes[ipOffset + 16]}.${bytes[ipOffset + 17]}`;
      const targetIp = `${bytes[ipOffset + 24]}.${bytes[ipOffset + 25]}.${bytes[ipOffset + 26]}.${bytes[ipOffset + 27]}`;
      return {
        ...base,
        src: senderIp,
        dst: targetIp,
        proto: "ARP",
        info: op === 1 ? `Who has ${targetIp}? Tell ${senderIp}` : `${senderIp} is at ${senderMac}`
      };
    }

    if (etherType === 0x0800 && bytes.length >= ipOffset + 20) {
      const ihl = (bytes[ipOffset] & 0x0f) * 4;
      const protoNum = bytes[ipOffset + 9];
      const src = `${bytes[ipOffset + 12]}.${bytes[ipOffset + 13]}.${bytes[ipOffset + 14]}.${bytes[ipOffset + 15]}`;
      const dst = `${bytes[ipOffset + 16]}.${bytes[ipOffset + 17]}.${bytes[ipOffset + 18]}.${bytes[ipOffset + 19]}`;
      return this._decodeTransport(bytes, ipOffset + ihl, protoNum, { ...base, src, dst });
    }

    if (etherType === 0x86dd && bytes.length >= ipOffset + 40) {
      const nh = bytes[ipOffset + 6];
      const fmtV6 = (start) => {
        const groups = [];
        for (let i = 0; i < 16; i += 2) {
          groups.push(((bytes[start + i] << 8) | bytes[start + i + 1]).toString(16));
        }
        return groups.join(":");
      };
      const src = fmtV6(ipOffset + 8);
      const dst = fmtV6(ipOffset + 24);
      return this._decodeTransport(bytes, ipOffset + 40, nh, { ...base, src, dst });
    }

    return {
      ...base,
      src: srcMac || "N/A",
      dst: dstMac || "N/A",
      proto: "Ethernet",
      info: `EtherType 0x${etherType.toString(16).padStart(4, "0")}`
    };
  }

  _decodeTransport(bytes, tOffset, protoNum, meta) {
    if (protoNum === 6 && bytes.length >= tOffset + 20) {
      const sport = (bytes[tOffset] << 8) | bytes[tOffset + 1];
      const dport = (bytes[tOffset + 2] << 8) | bytes[tOffset + 3];
      const dataOff = ((bytes[tOffset + 12] >> 4) & 0x0f) * 4;
      const flagsByte = bytes[tOffset + 13];
      const flagNames = [];
      if (flagsByte & 0x02) flagNames.push("SYN");
      if (flagsByte & 0x10) flagNames.push("ACK");
      if (flagsByte & 0x08) flagNames.push("PSH");
      if (flagsByte & 0x01) flagNames.push("FIN");
      if (flagsByte & 0x04) flagNames.push("RST");
      const flags = flagNames.join(", ");

      let proto = "TCP";
      let info = `${sport} -> ${dport}${flags ? ` [${flags}]` : ""}`;
      let payloadText = null;

      const pStart = tOffset + dataOff;
      if (pStart < bytes.length) {
        const payloadSlice = bytes.slice(pStart);
        const text = new TextDecoder("utf-8", { fatal: false }).decode(payloadSlice);
        if (/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|HTTP\/1\.)/.test(text)) {
          proto = "HTTP";
          payloadText = text;
          info = text.split(/\r?\n/)[0].slice(0, 90);
        } else if (sport === 443 || dport === 443 || (payloadSlice[0] === 0x16 && payloadSlice[1] === 0x03)) {
          proto = "TLS";
          info = `${sport} -> ${dport} [TLS Record, ${payloadSlice.length} bytes]`;
        }
      }

      return { ...meta, sport, dport, proto, flags, info, payloadText };
    }

    if (protoNum === 17 && bytes.length >= tOffset + 8) {
      const sport = (bytes[tOffset] << 8) | bytes[tOffset + 1];
      const dport = (bytes[tOffset + 2] << 8) | bytes[tOffset + 3];
      let proto = "UDP";
      let info = `${sport} -> ${dport} Len=${bytes.length - tOffset}`;

      if ((sport === 53 || dport === 53) && bytes.length >= tOffset + 20) {
        proto = "DNS";
        const qname = this._extractDnsQname(bytes, tOffset + 20);
        const isResp = (bytes[tOffset + 10] & 0x80) !== 0;
        info = qname ? `DNS ${isResp ? "Response" : "Query"}: ${qname}` : `DNS ${sport} -> ${dport}`;
      }

      return { ...meta, sport, dport, proto, info };
    }

    if (protoNum === 1 || protoNum === 58) {
      const type = bytes[tOffset] ?? 0;
      const code = bytes[tOffset + 1] ?? 0;
      return { ...meta, proto: "ICMP", info: `Type=${type} Code=${code}` };
    }

    return { ...meta, proto: "TCP", info: `IP Protocol ${protoNum}` };
  }

  _extractDnsQname(bytes, start) {
    const labels = [];
    let idx = start;
    while (idx < bytes.length) {
      const len = bytes[idx++];
      if (len === 0 || len > 63 || idx + len > bytes.length) break;
      labels.push(String.fromCharCode(...bytes.slice(idx, idx + len)));
      idx += len;
    }
    return labels.join(".");
  }

  // =========================================================
  // EXPORT REAL .PCAP & JSON (100% CLIENT-SAFE BLOB DOWNLOAD)
  // =========================================================
  buildBinaryPcap(packets) {
    const validPackets = packets
      .map(p => ({ pkt: p, bytes: this.getPacketBytes(p) }))
      .filter(item => item.bytes.length > 0);
    if (validPackets.length === 0) {
      throw new Error("No raw packet byte frames available to write into .pcap.");
    }

    const totalDataBytes = validPackets.reduce((acc, item) => acc + 16 + item.bytes.length, 0);
    const buffer = new ArrayBuffer(24 + totalDataBytes);
    const view = new DataView(buffer);
    const out = new Uint8Array(buffer);

    // Classic libpcap global header (little-endian, microsecond, Ethernet linktype 1)
    view.setUint32(0, 0xa1b2c3d4, true);
    view.setUint16(4, 2, true);
    view.setUint16(6, 4, true);
    view.setInt32(8, 0, true);
    view.setUint32(12, 0, true);
    view.setUint32(16, 65535, true);
    view.setUint32(20, 1, true);

    let offset = 24;
    for (const { pkt, bytes } of validPackets) {
      const epochNum = Number(pkt.epoch) || (Date.now() / 1000);
      const tsSec = Math.floor(epochNum);
      const tsUsec = Math.floor((epochNum - tsSec) * 1e6);
      const inclLen = bytes.length;
      const origLen = Math.max(pkt.len || inclLen, inclLen);

      view.setUint32(offset, tsSec, true);
      view.setUint32(offset + 4, tsUsec, true);
      view.setUint32(offset + 8, inclLen, true);
      view.setUint32(offset + 12, origLen, true);
      offset += 16;

      out.set(bytes, offset);
      offset += inclLen;
    }

    return new Blob([buffer], { type: "application/vnd.tcpdump.pcap" });
  }

  exportPcap() {
    const toExport = this.filteredPackets.length > 0 ? this.filteredPackets : this.packets;
    if (toExport.length === 0) {
      this.showToast("No packets to save. Capture live traffic or upload a capture file first.");
      return;
    }

    try {
      const blob = this.buildBinaryPcap(toExport);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `NetScope-Capture-${Date.now()}.pcap`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      this.showToast(`Saved ${toExport.length} real packets as .PCAP`);
    } catch (err) {
      this.showToast(`Save .PCAP error: ${err.message}`);
    }
  }

  openLegalModal(topic) {
    const modal = document.getElementById("legalModal");
    const titleEl = document.getElementById("legalModalTitle");
    const bodyEl = document.getElementById("legalModalBody");
    if (!modal || !titleEl || !bodyEl) return;

    const docs = {
      privacy: {
        title: "Privacy Policy",
        html: `<p><strong>Local-First Packet Processing:</strong> All live packet sniffing runs locally via your NetScope Capture Agent (<code>server.py</code>) and browser memory. Raw network payloads and PCAP captures are never uploaded to third-party servers.</p><p style="margin-top:10px;"><strong>Optional External Lookups:</strong> When analyzing uploaded PCAPs offline from the local MaxMind GeoLite2 database, public IP addresses may be queried against <code>ipwho.is</code> for geolocation. Private LAN IPs are never transmitted.</p><p style="margin-top:10px;"><strong>Authentication:</strong> Google and Email accounts are managed securely via Firebase Authentication.</p>`
      },
      terms: {
        title: "Terms of Service",
        html: `<p><strong>Authorized Use Only:</strong> NetScope is engineered for network diagnostics, educational forensics, and authorized security auditing. You must only capture or inspect traffic on networks you own or have explicit written authorization to monitor.</p><p style="margin-top:10px;"><strong>Licenses:</strong> Community Free is free for personal and educational use. Commercial SOC deployments require a valid Pro or Enterprise license.</p>`
      },
      security: {
        title: "Security Disclosure",
        html: `<p><strong>Responsible Disclosure:</strong> NetScope Security Labs treats security vulnerabilities with top priority. The Capture Agent binds strictly to loopback interfaces (<code>127.0.0.1</code> / <code>::1</code>) by default to prevent unauthorized remote packet access.</p><p style="margin-top:10px;">Report any discovered issues via our GitHub repository security tab at <code>github.com/omdahikar/NetScope</code>.</p>`
      },
      compliance: {
        title: "GDPR & SOC2 Readiness",
        html: `<p><strong>Data Minimization:</strong> Because NetScope processes packet captures locally on-premise and stores zero raw PCAP buffers in cloud databases, organizations retain full data sovereignty under GDPR Article 25 and SOC2 confidentiality principles.</p><p style="margin-top:10px;"><strong>Audit Controls:</strong> Export filtered captures directly to standard <code>.pcap</code> or <code>.json</code> formats for compliance archiving.</p>`
      }
    };

    const doc = docs[topic] || docs.privacy;
    titleEl.innerText = doc.title;
    bodyEl.innerHTML = doc.html;
    modal.classList.add("active");
  }

  closeLegalModal() {
    document.getElementById("legalModal")?.classList.remove("active");
  }

  exportPackets() {
    const toExport = this.filteredPackets.length > 0 ? this.filteredPackets : this.packets;
    if (toExport.length === 0) {
      this.showToast("No packets to export. Capture or upload traffic first.");
      return;
    }

    const blob = new Blob([JSON.stringify(toExport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const downloadAnchor = document.createElement("a");
    downloadAnchor.href = url;
    downloadAnchor.download = `NetScope-Capture-${Date.now()}.json`;
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    URL.revokeObjectURL(url);

    this.showToast(`Exported ${toExport.length} real packets to JSON`);
  }

  escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  showToast(message) {
    const container = document.getElementById("toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = "toast";
    toast.innerHTML = `<span>⚡</span> <span>${this.escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(40px)";
      toast.style.transition = "all 0.3s";
      setTimeout(() => toast.remove(), 300);
    }, 3400);
  }
}

window.addEventListener("DOMContentLoaded", () => {
  window.netscope = new NetScopeEngine();
});
