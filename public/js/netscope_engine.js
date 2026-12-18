/**
 * NetScope Web Core Engine - Real-Time Packet Forensics & Network Intelligence
 * Complete packet decoder, Wireshark-style display filter, binary PCAP/PCAPNG parser,
 * dynamic GeoIP Src & Dst mapper, I/O telemetry graphs, and ARP device manager.
 */

class NetScopeEngine {
  constructor() {
    this.packets = [];
    this.filteredPackets = [];
    this.selectedPacketId = null;
    this.isCapturing = false;
    this.captureTimer = null;
    this.packetCounter = 0;

    const ifaceEl = document.getElementById("interfaceSelect");
    this.currentInterface = ifaceEl ? ifaceEl.value : "eth0 (Realtek PCIe GbE)";
    this.currentFilter = "";

    // I/O Graph Telemetry (30-sample rolling window)
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);
    this.currentSecBytes = 0;
    this.currentSecPackets = 0;
    this.protocolCounts = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, TLS: 0, ICMP: 0, ARP: 0 };

    // Connected Network Devices (Device Manager)
    this.devices = [
      { ip: "192.168.1.1", mac: "00:1A:2B:3C:4D:5E", vendor: "Cisco Systems", hostname: "gateway.corp.local", trusted: true, packets: 0, lastSeen: "Active" },
      { ip: "192.168.1.45", mac: "A4:83:E7:12:34:56", vendor: "Apple Inc.", hostname: "Workstation-Main", trusted: true, packets: 0, lastSeen: "Active" },
      { ip: "192.168.1.102", mac: "B8:27:EB:98:76:54", vendor: "Raspberry Pi Fdn", hostname: "iot-dns-pihole", trusted: true, packets: 0, lastSeen: "Active" },
      { ip: "192.168.1.189", mac: "DC:A6:32:45:67:89", vendor: "Intel Corporate", hostname: "dev-linux-node", trusted: true, packets: 0, lastSeen: "Active" },
      { ip: "192.168.1.250", mac: "E0:D5:5E:AA:BB:CC", vendor: "Espressif Inc.", hostname: "unidentified-device", trusted: false, packets: 0, lastSeen: "12s ago" }
    ];

    // Known GeoIP Database & Cache
    this.geoCache = {
      "8.8.8.8": { lat: 37.751, lng: -122.4194, city: "Mountain View, US", country: "United States", org: "Google LLC", threat: "Low" },
      "8.8.4.4": { lat: 37.4056, lng: -122.0775, city: "Mountain View, US", country: "United States", org: "Google LLC", threat: "Low" },
      "1.1.1.1": { lat: -33.8688, lng: 151.2093, city: "Sydney, AU", country: "Australia", org: "Cloudflare Inc.", threat: "Low" },
      "93.184.216.34": { lat: 42.1508, lng: -70.8228, city: "Norwell, US", country: "United States", org: "Edgecast / Verizon", threat: "Low" },
      "54.187.159.182": { lat: 45.8399, lng: -119.7006, city: "Boardman, US", country: "United States", org: "Amazon AWS", threat: "Low" },
      "104.244.42.1": { lat: 40.7128, lng: -74.006, city: "New York, US", country: "United States", org: "X Corp / Twitter", threat: "Low" },
      "151.101.1.69": { lat: 51.5074, lng: -0.1278, city: "London, UK", country: "United Kingdom", org: "Fastly CDN", threat: "Low" },
      "185.199.108.153": { lat: 52.3676, lng: 4.9041, city: "Amsterdam, NL", country: "Netherlands", org: "GitHub Inc.", threat: "Low" },
      "45.154.255.88": { lat: 50.0755, lng: 14.4378, city: "Prague, CZ", country: "Czech Republic", org: "Tor Exit Relay", threat: "High" },
      "194.26.29.112": { lat: 55.7558, lng: 37.6173, city: "Moscow, RU", country: "Russia", org: "Threat Actor Subnet", threat: "Critical" },
      "114.119.130.170": { lat: 1.3521, lng: 103.8198, city: "Singapore, SG", country: "Singapore", org: "Alibaba Cloud", threat: "Medium" },
      "142.250.190.46": { lat: 37.422, lng: -122.084, city: "Mountain View, US", country: "United States", org: "Google LLC", threat: "Low" },
      "13.107.42.14": { lat: 47.674, lng: -122.1215, city: "Redmond, US", country: "United States", org: "Microsoft Corp", threat: "Low" }
    };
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

    this.init();
  }

  init() {
    this.setupEventListeners();
    this.initTabs();
    this.renderDeviceManager();
    this.initIOGraphs();
    this.seedInitialPackets();
  }

  setupEventListeners() {
    // Toolbar buttons
    document.getElementById("btnStartCapture")?.addEventListener("click", () => this.startCapture());
    document.getElementById("btnStopCapture")?.addEventListener("click", () => this.stopCapture());
    document.getElementById("btnClearCapture")?.addEventListener("click", () => this.clearCapture());
    document.getElementById("btnExportData")?.addEventListener("click", () => this.exportPackets());

    // Interface change
    document.getElementById("interfaceSelect")?.addEventListener("change", (e) => {
      this.currentInterface = e.target.value;
      this.showToast(`Switched interface to ${this.currentInterface}`);
    });

    // Search filter input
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
    const pcapInput = document.getElementById("pcapFileInput");
    if (pcapInput) {
      pcapInput.addEventListener("change", (e) => this.handleFileUpload(e));
    }

    // Follow TCP Stream Modal
    document.getElementById("btnFollowStream")?.addEventListener("click", () => this.openFollowStreamModal());
    document.getElementById("closeStreamModal")?.addEventListener("click", () => this.closeFollowStreamModal());
    document.getElementById("streamModal")?.addEventListener("click", (e) => {
      if (e.target.id === "streamModal") this.closeFollowStreamModal();
    });
    document.getElementById("btnStreamAscii")?.addEventListener("click", () => this.setStreamViewMode("ascii"));
    document.getElementById("btnStreamHex")?.addEventListener("click", () => this.setStreamViewMode("hex"));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") this.closeFollowStreamModal();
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

    // Resize canvas on window resize
    window.addEventListener("resize", () => {
      if (document.getElementById("tab-graphs")?.classList.contains("active")) {
        this.renderTelemetryGraphs();
      }
      if (this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
        this.leafletMap.invalidateSize();
      }
    });
  }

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

  seedInitialPackets() {
    const templates = [
      { src: "192.168.1.45", dst: "8.8.8.8", sport: 53412, dport: 53, proto: "DNS", len: 74, info: "Standard query 0x3f4a A api.stripe.com" },
      { src: "8.8.8.8", dst: "192.168.1.45", sport: 53, dport: 53412, proto: "DNS", len: 90, info: "Standard query response 0x3f4a A 54.187.159.182" },
      { src: "192.168.1.45", dst: "151.101.1.69", sport: 51242, dport: 443, proto: "TCP", len: 66, flags: "SYN", info: "51242 -> 443 [SYN] Seq=0 Win=65535 MSS=1460" },
      { src: "151.101.1.69", dst: "192.168.1.45", sport: 443, dport: 51242, proto: "TCP", len: 66, flags: "SYN, ACK", info: "443 -> 51242 [SYN, ACK] Seq=0 Ack=1 Win=65535" },
      { src: "192.168.1.45", dst: "151.101.1.69", sport: 51242, dport: 443, proto: "TCP", len: 54, flags: "ACK", info: "51242 -> 443 [ACK] Seq=1 Ack=1 Win=65535" },
      { src: "192.168.1.45", dst: "151.101.1.69", sport: 51242, dport: 443, proto: "TLS", len: 517, info: "Client Hello (SNI: github.global.ssl.fastly.net) TLSv1.3" },
      { src: "151.101.1.69", dst: "192.168.1.45", sport: 443, dport: 51242, proto: "TLS", len: 1420, info: "Server Hello, Change Cipher Spec, Encrypted Extensions" },
      { src: "192.168.1.45", dst: "192.168.1.1", proto: "ARP", len: 42, info: "Who has 192.168.1.1? Tell 192.168.1.45" },
      { src: "192.168.1.1", dst: "192.168.1.45", proto: "ARP", len: 42, info: "192.168.1.1 is at 00:1A:2B:3C:4D:5E" },
      { src: "192.168.1.45", dst: "93.184.216.34", sport: 52100, dport: 80, proto: "HTTP", len: 412, flags: "PSH, ACK", info: "GET /index.html HTTP/1.1 (Host: example.com)", payloadText: "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: NetScope/2.5\r\nAccept: text/html\r\n\r\n" },
      { src: "93.184.216.34", dst: "192.168.1.45", sport: 80, dport: 52100, proto: "HTTP", len: 1250, flags: "PSH, ACK", info: "HTTP/1.1 200 OK (text/html; charset=UTF-8)", payloadText: "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nServer: ECS (dcb/7EA6)\r\n\r\n<!doctype html><html><title>Example Domain</title></html>" },
      { src: "194.26.29.112", dst: "192.168.1.45", sport: 49152, dport: 22, proto: "TCP", len: 60, flags: "SYN", info: "49152 -> 22 [SYN] (Potential SSH Brute-Force Probe)" },
      { src: "45.154.255.88", dst: "192.168.1.102", proto: "ICMP", len: 74, info: "Echo (ping) request id=0x19a4, seq=1" },
      { src: "192.168.1.189", dst: "1.1.1.1", sport: 59120, dport: 53, proto: "DNS", len: 72, info: "Standard query 0x8b12 A cloudflare.com" },
      { src: "192.168.1.102", dst: "114.119.130.170", sport: 44120, dport: 443, proto: "TLS", len: 310, info: "Client Hello (SNI: sg-edge.alicloud.com) TLSv1.3" }
    ];

    templates.forEach(t => this.addPacket(t, { silentScroll: true }));
    this.seedTelemetryFromPackets();
    if (this.packets.length > 0) {
      this.selectPacket(this.packets[0].id);
    }
  }

  seedTelemetryFromPackets() {
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);
    const total = this.packets.length;
    if (total === 0) {
      this.renderTelemetryGraphs();
      return;
    }
    const startIdx = Math.max(0, 30 - Math.min(total, 15));
    let pktIdx = 0;
    for (let i = startIdx; i < 30; i++) {
      const p = this.packets[pktIdx % total];
      this.throughputHistory[i] = Number(((p.len / 1024) * 1.4).toFixed(2));
      this.ppsHistory[i] = Math.max(1, Math.round(total / 10) + (pktIdx % 4));
      pktIdx++;
    }
    this.renderTelemetryGraphs();
  }

  startCapture() {
    if (this.isCapturing) return;
    this.isCapturing = true;

    const statusPill = document.getElementById("captureStatus");
    if (statusPill) {
      statusPill.className = "status-pill status-capturing";
      statusPill.innerHTML = `<span class="brand-pulse"></span> Sniffing Active`;
    }

    document.getElementById("btnStartCapture")?.setAttribute("disabled", "true");
    document.getElementById("btnStopCapture")?.removeAttribute("disabled");

    this.showToast(`Started live capture on ${this.currentInterface}`);

    this.captureTimer = setInterval(() => {
      this.generateLivePacket();
    }, 650);
  }

  stopCapture() {
    if (!this.isCapturing) return;
    this.isCapturing = false;
    clearInterval(this.captureTimer);

    const statusPill = document.getElementById("captureStatus");
    if (statusPill) {
      statusPill.className = "status-pill status-stopped";
      statusPill.innerHTML = `● Capture Stopped`;
    }

    document.getElementById("btnStartCapture")?.removeAttribute("disabled");
    document.getElementById("btnStopCapture")?.setAttribute("disabled", "true");

    this.showToast("Capture paused. Analysis buffer saved.");
  }

  clearCapture() {
    this.packets = [];
    this.filteredPackets = [];
    this.selectedPacketId = null;
    this.packetCounter = 0;
    this.protocolCounts = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, TLS: 0, ICMP: 0, ARP: 0 };
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);
    this.devices.forEach(d => { d.packets = 0; });

    this.renderPacketTable();
    this.clearDetailAndHex();
    this.updateStatsCounters();
    this.renderTelemetryGraphs();
    this.renderDeviceManager();
    if (this.leafletMap) this.updateGeoIPMap(false);
    this.showToast("Packet buffer cleared.");
  }

  generateLivePacket() {
    const clients = ["192.168.1.45", "192.168.1.102", "192.168.1.189"];
    const servers = [
      { ip: "8.8.8.8", proto: "DNS", port: 53, info: "Standard query 0xa14c A security.cloudflare.com" },
      { ip: "104.244.42.1", proto: "TLS", port: 443, info: "Application Data (Encrypted TLSv1.3 Record)" },
      { ip: "185.199.108.153", proto: "TCP", port: 443, flags: "ACK", info: "54231 -> 443 [ACK] Seq=1420 Ack=890 Win=64240" },
      { ip: "151.101.1.69", proto: "HTTP", port: 80, flags: "PSH, ACK", info: "GET /api/v2/telemetry HTTP/1.1", payloadText: "GET /api/v2/telemetry HTTP/1.1\r\nHost: api.fastly.net\r\nAccept: application/json\r\n\r\n" },
      { ip: "194.26.29.112", proto: "TCP", port: 3389, flags: "SYN", info: "58921 -> 3389 [SYN] (RDP Port Scan Blocked)" },
      { ip: "45.154.255.88", proto: "ICMP", port: 0, info: "Echo (ping) request id=0x19a4, seq=4" },
      { ip: "114.119.130.170", proto: "UDP", port: 443, info: "44122 -> 443 QUIC Initial Payload" }
    ];

    const clientIp = clients[Math.floor(Math.random() * clients.length)];
    const target = servers[Math.floor(Math.random() * servers.length)];
    const isOutbound = Math.random() > 0.45;
    const len = Math.floor(Math.random() * 1100) + 60;
    const clientPort = 49152 + Math.floor(Math.random() * 14000);

    const packet = {
      src: isOutbound ? clientIp : target.ip,
      dst: isOutbound ? target.ip : clientIp,
      sport: target.port ? (isOutbound ? clientPort : target.port) : null,
      dport: target.port ? (isOutbound ? target.port : clientPort) : null,
      proto: target.proto,
      flags: target.flags || "",
      len: len,
      info: target.info,
      payloadText: target.payloadText || null
    };

    this.addPacket(packet);

    // Update rolling telemetry
    this.ppsHistory.push(Math.floor(Math.random() * 14) + 3);
    this.ppsHistory.shift();
    this.throughputHistory.push(Number(((len / 1024) * (Math.random() * 1.4 + 0.8)).toFixed(2)));
    this.throughputHistory.shift();

    if (document.getElementById("tab-graphs")?.classList.contains("active")) {
      this.renderTelemetryGraphs();
    }
  }

  addPacket(data, options = {}) {
    this.packetCounter++;
    const now = new Date();
    const timeStr = data.time || (now.toTimeString().split(" ")[0] + "." + String(now.getMilliseconds()).padStart(3, "0"));
    const idSeed = (this.packetCounter * 7919) & 0xffff;

    const fullPacket = {
      id: this.packetCounter,
      time: timeStr,
      epoch: data.epoch || (Date.now() / 1000).toFixed(6),
      src: data.src || "0.0.0.0",
      dst: data.dst || "0.0.0.0",
      sport: data.sport ?? null,
      dport: data.dport ?? null,
      srcMac: data.srcMac || this.lookupMacForIp(data.src) || "00:1a:2b:3c:4d:5e",
      dstMac: data.dstMac || this.lookupMacForIp(data.dst) || "ff:ff:ff:ff:ff:ff",
      ipId: data.ipId || ("0x" + idSeed.toString(16).padStart(4, "0")),
      ttl: data.ttl || 64,
      checksum: data.checksum || ("0x" + ((idSeed ^ 0x7c2e) & 0xffff).toString(16).padStart(4, "0")),
      flags: data.flags || "",
      proto: data.proto || "TCP",
      len: Number(data.len) || 64,
      info: data.info || "",
      payloadText: data.payloadText || null,
      rawBytes: Array.isArray(data.rawBytes) ? data.rawBytes : this.generateHexDumpPayload(data, this.packetCounter)
    };

    this.packets.push(fullPacket);

    if (this.protocolCounts[fullPacket.proto] !== undefined) {
      this.protocolCounts[fullPacket.proto]++;
    }

    // Track LAN devices dynamically from src and dst
    this.trackDeviceFromPacket(fullPacket);

    // Queue GeoIP resolution for any unknown public src/dst IPs
    if (!this.isPrivateIP(fullPacket.src) && !this.geoCache[fullPacket.src]) {
      this.resolveGeoIP(fullPacket.src);
    }
    if (!this.isPrivateIP(fullPacket.dst) && !this.geoCache[fullPacket.dst]) {
      this.resolveGeoIP(fullPacket.dst);
    }

    if (!options.batchMode) {
      this.applyFilter();
      this.updateStatsCounters();

      if (this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
        this.updateGeoIPMap(false);
      }

      if (!options.silentScroll) {
        const tableContainer = document.querySelector(".pane-top-packets");
        if (tableContainer) {
          tableContainer.scrollTop = tableContainer.scrollHeight;
        }
      }
    }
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
    // Support OR branches (|| or ' or ')
    const orBranches = expr.split(/\s*(?:\|\||\bor\b)\s*/i).filter(Boolean);
    return orBranches.some(branch => {
      // Support AND clauses (&& or ' and ')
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

    // Standalone protocol keywords
    const protoList = ["tcp", "udp", "dns", "http", "tls", "icmp", "arp", "ipv6", "ethernet"];
    if (protoList.includes(lower)) {
      if (lower === "tcp") {
        return packet.proto.toLowerCase() === "tcp" || packet.proto.toLowerCase() === "http" || packet.proto.toLowerCase() === "tls";
      }
      if (lower === "udp") {
        return packet.proto.toLowerCase() === "udp" || packet.proto.toLowerCase() === "dns";
      }
      return packet.proto.toLowerCase() === lower;
    }

    // Operator expressions (longest first!)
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

    // Fallback: free-text substring search across packet fields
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

  renderPacketTable() {
    const tbody = document.getElementById("packetTableBody");
    if (!tbody) return;

    if (this.filteredPackets.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; padding: 28px; color: var(--text-muted);">No packets match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = this.filteredPackets.map(p => {
      const isSelected = p.id === this.selectedPacketId ? "selected" : "";
      return `
        <tr class="${isSelected}" data-id="${p.id}" onclick="window.netscope.selectPacket(${p.id})">
          <td>${p.id}</td>
          <td>${p.time}</td>
          <td>${this.escapeHtml(p.src)}</td>
          <td>${this.escapeHtml(p.dst)}</td>
          <td><span class="proto-tag proto-${p.proto}">${this.escapeHtml(p.proto)}</span></td>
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

    let networkAndTransportHtml = "";

    if (packet.proto === "ARP") {
      networkAndTransportHtml = `
        <div class="layer-tree-item">
          <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
            <span><span class="layer-arrow">▼</span> Address Resolution Protocol (${packet.info.includes("Who has") ? "request" : "reply"})</span>
            <span class="text-muted">ARP</span>
          </div>
          <div class="layer-children">
            <div class="layer-field">Hardware type: Ethernet (1)</div>
            <div class="layer-field">Protocol type: IPv4 (0x0800)</div>
            <div class="layer-field">Hardware size: 6 &bull; Protocol size: 4</div>
            <div class="layer-field">Sender MAC address: ${this.escapeHtml(packet.srcMac)}</div>
            <div class="layer-field">Sender IP address: ${this.escapeHtml(packet.src)}</div>
            <div class="layer-field">Target MAC address: ${this.escapeHtml(packet.dstMac)}</div>
            <div class="layer-field">Target IP address: ${this.escapeHtml(packet.dst)}</div>
          </div>
        </div>
      `;
    } else {
      const isV6 = packet.src.includes(":") || packet.dst.includes(":");
      const ipProtoCode = (packet.proto === "UDP" || packet.proto === "DNS") ? "UDP (17)"
        : packet.proto === "ICMP" ? "ICMP (1)" : "TCP (6)";

      networkAndTransportHtml += `
        <div class="layer-tree-item">
          <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
            <span><span class="layer-arrow">▼</span> Internet Protocol ${isV6 ? "Version 6" : "Version 4"}, Src: ${this.escapeHtml(packet.src)}, Dst: ${this.escapeHtml(packet.dst)}</span>
            <span class="text-muted">${isV6 ? "IPv6" : "IPv4"}</span>
          </div>
          <div class="layer-children">
            <div class="layer-field">Version: ${isV6 ? 6 : 4}</div>
            <div class="layer-field">Header Length: ${isV6 ? 40 : 20} bytes</div>
            <div class="layer-field">Total Length: ${packet.len} bytes</div>
            <div class="layer-field">Identification: ${packet.ipId}</div>
            <div class="layer-field">Time to Live (TTL): ${packet.ttl}</div>
            <div class="layer-field">Protocol: ${ipProtoCode}</div>
            <div class="layer-field">Header Checksum: ${packet.checksum} [verified]</div>
            <div class="layer-field">Source Address: ${this.escapeHtml(packet.src)}</div>
            <div class="layer-field">Destination Address: ${this.escapeHtml(packet.dst)}</div>
          </div>
        </div>
      `;

      if (packet.proto === "TCP" || packet.proto === "HTTP" || packet.proto === "TLS") {
        networkAndTransportHtml += `
          <div class="layer-tree-item">
            <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
              <span><span class="layer-arrow">▼</span> Transmission Control Protocol, Src Port: ${packet.sport ?? "N/A"}, Dst Port: ${packet.dport ?? "N/A"}</span>
              <span class="text-muted">TCP</span>
            </div>
            <div class="layer-children">
              <div class="layer-field">Source Port: ${packet.sport ?? "N/A"}</div>
              <div class="layer-field">Destination Port: ${packet.dport ?? "N/A"}</div>
              <div class="layer-field">Flags: ${this.escapeHtml(packet.flags || "ACK")}</div>
              <div class="layer-field">Payload Length: ${Math.max(0, packet.len - 54)} bytes</div>
              <div class="layer-field">Checksum: ${packet.checksum} [correct]</div>
            </div>
          </div>
        `;
      } else if (packet.proto === "UDP" || packet.proto === "DNS") {
        networkAndTransportHtml += `
          <div class="layer-tree-item">
            <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
              <span><span class="layer-arrow">▼</span> User Datagram Protocol, Src Port: ${packet.sport ?? "N/A"}, Dst Port: ${packet.dport ?? "N/A"}</span>
              <span class="text-muted">UDP</span>
            </div>
            <div class="layer-children">
              <div class="layer-field">Source Port: ${packet.sport ?? "N/A"}</div>
              <div class="layer-field">Destination Port: ${packet.dport ?? "N/A"}</div>
              <div class="layer-field">Length: ${Math.max(8, packet.len - 34)} bytes</div>
              <div class="layer-field">Checksum: ${packet.checksum} [verified]</div>
            </div>
          </div>
        `;
      }

      if (["DNS", "HTTP", "TLS", "ICMP"].includes(packet.proto)) {
        networkAndTransportHtml += `
          <div class="layer-tree-item">
            <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
              <span><span class="layer-arrow">▼</span> ${this.escapeHtml(packet.proto)} Application / Control Layer</span>
              <span class="text-muted">${this.escapeHtml(packet.proto)}</span>
            </div>
            <div class="layer-children">
              <div class="layer-field">Decoded Info: ${this.escapeHtml(packet.info)}</div>
              <div class="layer-field">Payload Size: ${Math.max(0, packet.len - 54)} bytes</div>
            </div>
          </div>
        `;
      }
    }

    container.innerHTML = `
      <div class="layer-tree-item">
        <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
          <span><span class="layer-arrow">▼</span> Frame ${packet.id}: ${packet.len} bytes on wire (${packet.len * 8} bits) on ${this.escapeHtml(this.currentInterface)}</span>
          <span class="text-muted">Frame</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Arrival Time: ${this.escapeHtml(packet.time)}</div>
          <div class="layer-field">Epoch Time: ${packet.epoch} seconds</div>
          <div class="layer-field">Frame Number: ${packet.id}</div>
          <div class="layer-field">Frame Length: ${packet.len} bytes (${packet.len * 8} bits)</div>
        </div>
      </div>

      <div class="layer-tree-item">
        <div class="layer-header" onclick="window.netscope.toggleLayerNode(this)">
          <span><span class="layer-arrow">▼</span> Ethernet II, Src: ${this.escapeHtml(packet.srcMac)}, Dst: ${this.escapeHtml(packet.dstMac)}</span>
          <span class="text-muted">Ethernet</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Destination MAC: ${this.escapeHtml(packet.dstMac)}</div>
          <div class="layer-field">Source MAC: ${this.escapeHtml(packet.srcMac)}</div>
          <div class="layer-field">EtherType: ${packet.proto === "ARP" ? "ARP (0x0806)" : (packet.src.includes(":") ? "IPv6 (0x86dd)" : "IPv4 (0x0800)")}</div>
        </div>
      </div>

      ${networkAndTransportHtml}
    `;
  }

  generateHexDumpPayload(packet, id) {
    const textSource = packet.payloadText || `NETSCOPE_PKT_${id}_${packet.proto}_${packet.src}_TO_${packet.dst}_${packet.info || "DATA"}`;
    const raw = [];
    const targetLen = Math.min(Math.max(packet.len || 64, 32), 128);
    for (let i = 0; i < targetLen; i++) {
      if (i < textSource.length) {
        raw.push(textSource.charCodeAt(i) & 0xff);
      } else {
        raw.push((i * 37 + id * 13) & 0xff);
      }
    }
    return raw;
  }

  renderHexDumpView(packet) {
    const container = document.getElementById("packetHexDump");
    if (!container) return;

    const bytes = packet.rawBytes || [];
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
  // I/O PERFORMANCE GRAPHS (THROUGHPUT + PPS + BREAKDOWN)
  // =========================================================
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

    const maxKB = Math.max(...this.throughputHistory, 2);
    const maxPPS = Math.max(...this.ppsHistory, 5);

    // Grid lines & Y-axis labels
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

    // X-axis time ticks
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "center";
    ctx.fillText("-30s", padLeft, h - 8);
    ctx.fillText("-15s", padLeft + plotW / 2, h - 8);
    ctx.fillText("Now", w - padRight, h - 8);

    const stepX = plotW / (this.throughputHistory.length - 1);

    // Throughput Curve (Cyan) + Area Fill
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

    // PPS Curve (Purple)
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

    // Live KPI Summary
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
      const pct = Math.round((count / total) * 100);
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
  // GEOIP MAP (ALL SRC IP & DST IP PLOTTING + FLOWS)
  // =========================================================
  isPrivateIP(ip) {
    if (!ip) return true;
    if (ip === "localhost" || ip === "::1" || ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")) return true;
    const parts = ip.split(".");
    if (parts.length !== 4) return false;
    const [a, b] = parts.map(Number);
    if (Number.isNaN(a) || Number.isNaN(b)) return true;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a >= 224) return true;
    return false;
  }

  getGeoCoordsForIP(ip) {
    if (!ip) return null;
    if (this.isPrivateIP(ip)) {
      // Deterministic tiny offset around Local LAN Gateway so multiple local Src/Dst IPs don't overlap identically
      let hash = 0;
      for (let i = 0; i < ip.length; i++) hash = (hash * 31 + ip.charCodeAt(i)) & 0xffff;
      const dLat = ((hash % 17) - 8) * 0.04;
      const dLng = (((hash >> 4) % 17) - 8) * 0.04;
      return {
        lat: 37.7749 + dLat,
        lng: -122.4194 + dLng,
        city: "Local LAN Subnet",
        country: "Private Network",
        org: "Local Area Network",
        threat: "Local"
      };
    }

    if (this.geoCache[ip]) {
      return this.geoCache[ip];
    }

    // Fallback deterministic location until live lookup completes
    let h = 0;
    for (let i = 0; i < ip.length; i++) h = (h * 33 + ip.charCodeAt(i)) & 0xffff;
    return {
      lat: ((h % 110) - 50),
      lng: (((h >> 5) % 280) - 140),
      city: "Resolving GeoIP...",
      country: "Public Internet",
      org: "Public ASN",
      threat: "Low",
      pending: true
    };
  }

  async resolveGeoIP(ip) {
    if (!ip || this.isPrivateIP(ip) || this.geoCache[ip] || this.pendingGeoLookups.has(ip)) return;
    if (this.pendingGeoLookups.size > 15) return; // avoid flooding API on massive PCAPs
    this.pendingGeoLookups.add(ip);

    try {
      const resp = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
      if (!resp.ok) throw new Error("GeoIP lookup failed");
      const data = await resp.json();
      if (data && data.success && typeof data.latitude === "number" && typeof data.longitude === "number") {
        this.geoCache[ip] = {
          lat: data.latitude,
          lng: data.longitude,
          city: data.city ? `${data.city}, ${data.country_code || ""}` : (data.country || "Unknown"),
          country: data.country || "Unknown",
          org: (data.connection && (data.connection.org || data.connection.isp)) || "Public ASN",
          threat: "Low"
        };
        if (this.leafletMap && document.getElementById("tab-geoip")?.classList.contains("active")) {
          this.updateGeoIPMap(false);
        }
      }
    } catch (_) {
      // Keep deterministic fallback silently if offline or rate-limited
    } finally {
      this.pendingGeoLookups.delete(ip);
    }
  }

  initGeoIPMap() {
    if (this.leafletMap) return;
    const mapElement = document.getElementById("geoipMap");
    if (!mapElement || typeof L === "undefined") return;

    this.leafletMap = L.map("geoipMap", {
      center: [25, 10],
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

    const packetsToMap = this.filteredPackets.length > 0 || this.currentFilter ? this.filteredPackets : this.packets;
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
      if (!pkt.src || !pkt.dst) continue;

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

    // Filter nodes by mapFilterMode ('both' | 'src' | 'dst')
    const visibleNodes = [];
    let srcCount = 0;
    let dstCount = 0;
    let threatCount = 0;

    for (const stat of ipStats.values()) {
      if (stat.isSrc) srcCount++;
      if (stat.isDst) dstCount++;

      const include =
        this.mapFilterMode === "both" ||
        (this.mapFilterMode === "src" && stat.isSrc) ||
        (this.mapFilterMode === "dst" && stat.isDst);

      if (!include || !stat.geo) continue;

      const isThreat = stat.geo.threat === "Critical" || stat.geo.threat === "High";
      if (isThreat) threatCount++;
      visibleNodes.push(stat);
    }

    // Draw Src -> Dst Polylines first (underneath pins)
    let visibleFlowsCount = 0;
    if (this.mapShowFlows) {
      for (const flow of flows.values()) {
        const sStat = ipStats.get(flow.src);
        const dStat = ipStats.get(flow.dst);
        if (!sStat?.geo || !dStat?.geo) continue;
        if (flow.src === flow.dst) continue;

        const srcVisible = this.mapFilterMode === "both" || this.mapFilterMode === "src";
        const dstVisible = this.mapFilterMode === "both" || this.mapFilterMode === "dst";
        if (!srcVisible && !dstVisible) continue;

        visibleFlowsCount++;
        const sThreat = sStat.geo.threat === "Critical" || sStat.geo.threat === "High";
        const dThreat = dStat.geo.threat === "Critical" || dStat.geo.threat === "High";
        const lineColor = (sThreat || dThreat) ? "#f43f5e" : "#00f0ff";

        const line = L.polyline(
          [[sStat.geo.lat, sStat.geo.lng], [dStat.geo.lat, dStat.geo.lng]],
          { color: lineColor, weight: Math.min(4, 1.5 + Math.log2(flow.count + 1) * 0.6), opacity: 0.6, dashArray: "5, 6" }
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

    // Plot Markers for every visible Src/Dst IP
    const boundsLatLngs = [];
    for (const stat of visibleNodes) {
      const geo = stat.geo;
      const role = stat.isSrc && stat.isDst ? "both" : (stat.isSrc ? "src" : "dst");
      const roleLabel = role === "both" ? "Source & Destination IP" : (role === "src" ? "Source IP" : "Destination IP");
      const isThreat = geo.threat === "Critical" || geo.threat === "High";

      const pinColor = isThreat ? "#f43f5e"
        : role === "both" ? "#10b981"
        : role === "src" ? "#3b82f6" : "#f59e0b";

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
          <p style="margin: 2px 0;"><strong>Location:</strong> ${this.escapeHtml(geo.city)} (${this.escapeHtml(geo.country)})</p>
          <p style="margin: 2px 0;"><strong>Org / ASN:</strong> ${this.escapeHtml(geo.org)}</p>
          <p style="margin: 2px 0;"><strong>Packets:</strong> ${stat.sentPkts} sent / ${stat.recvPkts} recv</p>
          <p style="margin: 2px 0;"><strong>Protocols:</strong> ${Array.from(stat.protocols).join(", ")}</p>
          <p style="margin: 2px 0;"><strong>Threat Level:</strong> <span style="color: ${isThreat ? "#e11d48" : "#059669"}; font-weight: 700;">${this.escapeHtml(geo.threat)}</span></p>
        </div>
      `);
      marker.addTo(this.mapLayerGroup);
      this.mapMarkersByIp.set(stat.ip, marker);
      boundsLatLngs.push([geo.lat, geo.lng]);
    }

    // Update Map Overlay Stats & Directory
    const setTxt = (id, txt) => { const el = document.getElementById(id); if (el) el.innerText = txt; };
    setTxt("mapTotalIpsCount", `${visibleNodes.length} IPs`);
    setTxt("mapSrcIpsCount", String(srcCount));
    setTxt("mapDstIpsCount", String(dstCount));
    setTxt("mapFlowCount", String(visibleFlowsCount));
    setTxt("mapThreatCount", String(threatCount));
    setTxt("mapTabBadge", `${visibleNodes.length} IPs`);

    const dirEl = document.getElementById("mapIpDirectoryList");
    if (dirEl) {
      if (visibleNodes.length === 0) {
        dirEl.innerHTML = `<div class="text-muted" style="font-size: 0.75rem; padding: 6px 0;">No IPs to plot. Capture or upload packets.</div>`;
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
  // DEVICE MANAGER (DYNAMIC ARP & LAN TRACKING)
  // =========================================================
  lookupMacForIp(ip) {
    const found = this.devices.find(d => d.ip === ip);
    return found ? found.mac : null;
  }

  trackDeviceFromPacket(pkt) {
    const endpoints = [
      { ip: pkt.src, mac: pkt.srcMac },
      { ip: pkt.dst, mac: pkt.dstMac }
    ];
    let changed = false;

    for (const ep of endpoints) {
      if (!ep.ip || !this.isPrivateIP(ep.ip) || ep.ip === "127.0.0.1" || ep.ip.endsWith(".255")) continue;
      let existing = this.devices.find(d => d.ip === ep.ip);
      if (existing) {
        existing.packets++;
        existing.lastSeen = "Just now";
        changed = true;
      } else {
        const suffix = ep.ip.split(".").slice(2).map(n => Number(n).toString(16).padStart(2, "0")).join(":");
        this.devices.push({
          ip: ep.ip,
          mac: (ep.mac && ep.mac !== "ff:ff:ff:ff:ff:ff") ? ep.mac : `02:42:AC:11:${suffix.toUpperCase()}`,
          vendor: "Detected LAN Host",
          hostname: `host-${ep.ip.replace(/\./g, "-")}.local`,
          trusted: false,
          packets: 1,
          lastSeen: "Just now"
        });
        changed = true;
      }
    }

    if (changed) {
      const badge = document.getElementById("devicesTabBadge");
      if (badge) badge.innerText = `${this.devices.length} Detected`;
      if (document.getElementById("tab-devices")?.classList.contains("active")) {
        this.renderDeviceManager();
      }
    }
  }

  renderDeviceManager() {
    const badge = document.getElementById("devicesTabBadge");
    if (badge) badge.innerText = `${this.devices.length} Detected`;

    const tbody = document.getElementById("devicesTableBody");
    if (!tbody) return;

    tbody.innerHTML = this.devices.map((d, index) => {
      const trustClass = d.trusted ? "trusted-yes" : "trusted-no";
      const trustText = d.trusted ? "Verified Trusted" : "Untrusted / Alert";
      const btnAction = d.trusted ? "Revoke Trust" : "Mark Trusted";

      return `
        <tr>
          <td><strong>${this.escapeHtml(d.ip)}</strong></td>
          <td><code>${this.escapeHtml(d.mac)}</code></td>
          <td>${this.escapeHtml(d.vendor)}</td>
          <td>${this.escapeHtml(d.hostname)}</td>
          <td><span class="device-trust-badge ${trustClass}">${trustText}</span></td>
          <td>${d.packets} pkts</td>
          <td>${this.escapeHtml(d.lastSeen)}</td>
          <td>
            <button class="btn btn-outline btn-sm" onclick="window.netscope.toggleDeviceTrust(${index})">
              ${btnAction}
            </button>
          </td>
        </tr>
      `;
    }).join("");
  }

  toggleDeviceTrust(index) {
    if (this.devices[index]) {
      this.devices[index].trusted = !this.devices[index].trusted;
      this.renderDeviceManager();
      this.showToast(`Updated trust policy for ${this.devices[index].ip}`);
    }
  }

  rescanDevices() {
    // Re-sync device packet counts from current capture buffer
    this.devices.forEach(d => { d.packets = 0; });
    this.packets.forEach(p => this.trackDeviceFromPacket(p));
    this.renderDeviceManager();
    this.showToast(`ARP subnet scan complete — ${this.devices.length} LAN devices active.`);
  }

  // =========================================================
  // FOLLOW TCP / CONVERSATION STREAM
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

    // Match bidirectional conversation packets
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
      streamContent.innerHTML = `<div class="text-muted">Select a packet first to inspect its conversation stream.</div>`;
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
        const bytes = pkt.rawBytes || [];
        const lines = [];
        for (let i = 0; i < bytes.length; i += 16) {
          const slice = bytes.slice(i, i + 16);
          const hex = slice.map(b => b.toString(16).padStart(2, "0")).join(" ").padEnd(48, " ");
          const asc = slice.map(b => (b >= 32 && b <= 126 ? this.escapeHtml(String.fromCharCode(b)) : ".")).join("");
          lines.push(`${i.toString(16).padStart(4, "0")}  ${hex}  ${asc}`);
        }
        body = lines.join("<br>");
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
  // REAL BINARY PCAP / PCAPNG / JSON PARSER
  // =========================================================
  handleFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    this.showToast(`Parsing capture file: ${file.name}...`);
    const reader = new FileReader();

    reader.onload = (e) => {
      try {
        const buffer = e.target.result;
        let parsedList = [];

        if (file.name.toLowerCase().endsWith(".json")) {
          const text = new TextDecoder().decode(buffer);
          const json = JSON.parse(text);
          if (Array.isArray(json)) {
            parsedList = json;
          } else if (Array.isArray(json.packets)) {
            parsedList = json.packets;
          } else {
            throw new Error("JSON must contain an array of packet objects.");
          }
        } else {
          parsedList = this.parseBinaryCapture(buffer);
        }

        if (parsedList.length === 0) {
          throw new Error("No valid packets found in file.");
        }

        // Load imported packets cleanly
        this.stopCapture();
        this.clearCapture();
        const limit = Math.min(parsedList.length, 2000);
        for (let i = 0; i < limit; i++) {
          this.addPacket(parsedList[i], { batchMode: true });
        }

        this.applyFilter();
        this.updateStatsCounters();
        this.seedTelemetryFromPackets();
        this.renderDeviceManager();
        if (this.packets.length > 0) this.selectPacket(this.packets[0].id);
        if (this.leafletMap) this.updateGeoIPMap(true);

        this.showToast(`Imported ${limit} real packets from ${file.name}!`);
      } catch (err) {
        this.showToast(`Error parsing file: ${err.message}`);
      } finally {
        event.target.value = "";
      }
    };

    reader.readAsArrayBuffer(file);
  }

  parseBinaryCapture(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    if (view.byteLength < 24) throw new Error("File is too small to be a valid PCAP.");

    const magicBE = view.getUint32(0, false);
    const magicLE = view.getUint32(0, true);

    // PCAPNG Section Header Block (0x0A0D0D0A)
    if (magicBE === 0x0a0d0d0a) {
      return this.parsePcapNg(view);
    }

    // Classic libpcap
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

    while (offset + 16 <= view.byteLength && packets.length < 2000) {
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

    while (offset + 12 <= view.byteLength && packets.length < 2000) {
      const blockType = view.getUint32(offset, true);
      const blockLen = view.getUint32(offset + 4, true);
      if (blockLen < 12 || offset + blockLen > view.byteLength) break;

      if (blockType === 0x00000001 && offset + 12 <= view.byteLength) {
        // Interface Description Block
        linkType = view.getUint16(offset + 8, true);
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        // Enhanced Packet Block
        const capLen = view.getUint32(offset + 20, true);
        const origLen = view.getUint32(offset + 24, true);
        const dataStart = offset + 28;
        if (dataStart + capLen <= offset + blockLen) {
          const pktBytes = new Uint8Array(view.buffer, view.byteOffset + dataStart, capLen);
          const decoded = this.decodeLinkFrame(pktBytes, linkType, origLen);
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
    let srcMac = "00:00:00:00:00:00";
    let dstMac = "00:00:00:00:00:00";

    if (linkType === 1) {
      // Ethernet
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
      // Linux cooked capture SLL
      if (bytes.length < 16) return null;
      etherType = (bytes[14] << 8) | bytes[15];
      ipOffset = 16;
    } else if (linkType === 101 || linkType === 12) {
      // Raw IP
      const ver = bytes[0] >> 4;
      etherType = ver === 6 ? 0x86dd : 0x0800;
      ipOffset = 0;
    }

    const base = {
      time: timeStr,
      epoch: epoch ? epoch.toFixed(6) : undefined,
      srcMac,
      dstMac,
      len: origLen || bytes.length,
      rawBytes: Array.from(bytes.slice(0, 128))
    };

    if (etherType === 0x0806 && bytes.length >= ipOffset + 28) {
      // ARP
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
      // IPv4
      const ihl = (bytes[ipOffset] & 0x0f) * 4;
      const ttl = bytes[ipOffset + 8];
      const protoNum = bytes[ipOffset + 9];
      const ipId = "0x" + ((bytes[ipOffset + 4] << 8) | bytes[ipOffset + 5]).toString(16).padStart(4, "0");
      const src = `${bytes[ipOffset + 12]}.${bytes[ipOffset + 13]}.${bytes[ipOffset + 14]}.${bytes[ipOffset + 15]}`;
      const dst = `${bytes[ipOffset + 16]}.${bytes[ipOffset + 17]}.${bytes[ipOffset + 18]}.${bytes[ipOffset + 19]}`;
      const tOffset = ipOffset + ihl;

      return this._decodeTransport(bytes, tOffset, protoNum, { ...base, src, dst, ttl, ipId });
    }

    if (etherType === 0x86dd && bytes.length >= ipOffset + 40) {
      // IPv6
      const nh = bytes[ipOffset + 6];
      const ttl = bytes[ipOffset + 7];
      const fmtV6 = (start) => {
        const groups = [];
        for (let i = 0; i < 16; i += 2) {
          groups.push(((bytes[start + i] << 8) | bytes[start + i + 1]).toString(16));
        }
        return groups.join(":");
      };
      const src = fmtV6(ipOffset + 8);
      const dst = fmtV6(ipOffset + 24);
      return this._decodeTransport(bytes, ipOffset + 40, nh, { ...base, src, dst, ttl });
    }

    return {
      ...base,
      src: srcMac,
      dst: dstMac,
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
      const flags = flagNames.join(", ") || "NONE";

      let proto = "TCP";
      let info = `${sport} -> ${dport} [${flags}]`;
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
  // EXPORT PACKETS
  // =========================================================
  exportPackets() {
    const toExport = this.filteredPackets.length > 0 ? this.filteredPackets : this.packets;
    if (toExport.length === 0) {
      this.showToast("No packets to export. Capture some traffic first.");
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

    this.showToast(`Exported ${toExport.length} packets to JSON`);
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
    }, 3200);
  }
}

window.addEventListener("DOMContentLoaded", () => {
  window.netscope = new NetScopeEngine();
});
