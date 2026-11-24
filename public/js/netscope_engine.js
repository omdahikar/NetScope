/**
 * NetScope Web Core Engine - Real-Time Packet Forensics & Network Intelligence
 */

class NetScopeEngine {
  constructor() {
    this.packets = [];
    this.filteredPackets = [];
    this.selectedPacketId = null;
    this.isCapturing = false;
    this.captureTimer = null;
    this.packetCounter = 0;
    this.currentInterface = "eth0";
    this.currentFilter = "";
    
    // I/O Graph Telemetry
    this.throughputHistory = Array(30).fill(0);
    this.ppsHistory = Array(30).fill(0);
    this.protocolCounts = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, TLS: 0, ICMP: 0, ARP: 0 };
    
    // Connected Network Devices (Device Manager)
    this.devices = [
      { ip: "192.168.1.1", mac: "00:1A:2B:3C:4D:5E", vendor: "Cisco Systems", hostname: "gateway.corp.local", trusted: true, packets: 142, lastSeen: "Just now" },
      { ip: "192.168.1.45", mac: "A4:83:E7:12:34:56", vendor: "Apple Inc.", hostname: "Alex-MacBook-Pro", trusted: true, packets: 89, lastSeen: "Just now" },
      { ip: "192.168.1.102", mac: "B8:27:EB:98:76:54", vendor: "Raspberry Pi Fdn", hostname: "iot-dns-pihole", trusted: true, packets: 340, lastSeen: "Just now" },
      { ip: "192.168.1.189", mac: "DC:A6:32:45:67:89", vendor: "Intel Corporate", hostname: "dev-linux-node", trusted: true, packets: 215, lastSeen: "Just now" },
      { ip: "192.168.1.250", mac: "E0:D5:5E:AA:BB:CC", vendor: "Unknown / Espressif", hostname: "unidentified-device", trusted: false, packets: 42, lastSeen: "12s ago" }
    ];
    
    // GeoIP Nodes Database
    this.geoNodes = [
      { ip: "8.8.8.8", host: "dns.google", lat: 37.751, lng: -122.4194, city: "Mountain View, US", country: "United States", org: "Google LLC", threat: "Low" },
      { ip: "1.1.1.1", host: "one.one.one.one", lat: -33.8688, lng: 151.2093, city: "Sydney, AU", country: "Australia", org: "Cloudflare", threat: "Low" },
      { ip: "104.244.42.1", host: "t.co", lat: 40.7128, lng: -74.006, city: "New York, US", country: "United States", org: "Twitter/X Corp", threat: "Low" },
      { ip: "151.101.1.69", host: "github.global.ssl.fastly.net", lat: 51.5074, lng: -0.1278, city: "London, UK", country: "United Kingdom", org: "Fastly CDN", threat: "Low" },
      { ip: "185.199.108.153", host: "github.com", lat: 52.3676, lng: 4.9041, city: "Amsterdam, NL", country: "Netherlands", org: "GitHub Inc.", threat: "Low" },
      { ip: "45.154.255.88", host: "tor-exit-node.cz", lat: 50.0755, lng: 14.4378, city: "Prague, CZ", country: "Czech Republic", org: "Tor Exit Relay", threat: "High" },
      { ip: "194.26.29.112", host: "scanner.shadow-broker.ru", lat: 55.7558, lng: 37.6173, city: "Moscow, RU", country: "Russia", org: "Threat Actor Subnet", threat: "Critical" },
      { ip: "114.119.130.170", host: "sg-edge.alicloud.com", lat: 1.3521, lng: 103.8198, city: "Singapore, SG", country: "Singapore", org: "Alibaba Cloud", threat: "Medium" }
    ];

    this.leafletMap = null;
    this.mapMarkers = [];
    this.mapPolylines = [];

    this.init();
  }

  init() {
    this.setupEventListeners();
    this.initTabs();
    this.renderDeviceManager();
    this.initIOGraphs();
    
    // Generate initial rich packet dataset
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
        this.currentFilter = e.target.value.trim().toLowerCase();
        this.applyFilter();
      });
    }

    // PCAP File Upload Dropzone
    const pcapInput = document.getElementById("pcapFileInput");
    if (pcapInput) {
      pcapInput.addEventListener("change", (e) => this.handleFileUpload(e));
    }

    // Follow stream button
    document.getElementById("btnFollowStream")?.addEventListener("click", () => this.openFollowStreamModal());
    document.getElementById("closeStreamModal")?.addEventListener("click", () => this.closeFollowStreamModal());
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

        // If Map tab opened, invalidate size to render properly
        if (target === "tab-geoip") {
          setTimeout(() => {
            this.initGeoIPMap();
            if (this.leafletMap) this.leafletMap.invalidateSize();
          }, 100);
        }
      });
    });
  }

  seedInitialPackets() {
    const templates = [
      { src: "192.168.1.45", dst: "8.8.8.8", proto: "DNS", len: 74, info: "Standard query 0x3f4a A api.stripe.com" },
      { src: "8.8.8.8", dst: "192.168.1.45", proto: "DNS", len: 90, info: "Standard query response 0x3f4a A 54.187.159.182" },
      { src: "192.168.1.45", dst: "151.101.1.69", proto: "TCP", len: 66, info: "51242 -> 443 [SYN] Seq=0 Win=65535 MSS=1460" },
      { src: "151.101.1.69", dst: "192.168.1.45", proto: "TCP", len: 66, info: "443 -> 51242 [SYN, ACK] Seq=0 Ack=1 Win=65535" },
      { src: "192.168.1.45", dst: "151.101.1.69", proto: "TCP", len: 54, info: "51242 -> 443 [ACK] Seq=1 Ack=1 Win=65535" },
      { src: "192.168.1.45", dst: "151.101.1.69", proto: "TLS", len: 517, info: "Client Hello (SNI: github.global.ssl.fastly.net) TLSv1.3" },
      { src: "151.101.1.69", dst: "192.168.1.45", proto: "TLS", len: 1420, info: "Server Hello, Change Cipher Spec, Encrypted Extensions" },
      { src: "192.168.1.45", dst: "192.168.1.1", proto: "ARP", len: 42, info: "Who has 192.168.1.1? Tell 192.168.1.45" },
      { src: "192.168.1.1", dst: "192.168.1.45", proto: "ARP", len: 42, info: "192.168.1.1 is at 00:1A:2B:3C:4D:5E" },
      { src: "192.168.1.45", dst: "93.184.216.34", proto: "HTTP", len: 412, info: "GET /index.html HTTP/1.1 (Host: example.com)" },
      { src: "93.184.216.34", dst: "192.168.1.45", proto: "HTTP", len: 1250, info: "HTTP/1.1 200 OK (text/html; charset=UTF-8)" },
      { src: "194.26.29.112", dst: "192.168.1.45", proto: "TCP", len: 60, info: "49152 -> 22 [SYN] (Potential SSH Brute-Force Probe)" }
    ];

    templates.forEach(t => this.addPacket(t));
    if (this.packets.length > 0) {
      this.selectPacket(this.packets[0].id);
    }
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

    // Simulation loop generating live packets every 400-900ms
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
    this.renderPacketTable();
    this.clearDetailAndHex();
    this.updateStatsCounters();
    this.showToast("Packet buffer cleared.");
  }

  generateLivePacket() {
    const clients = ["192.168.1.45", "192.168.1.102", "192.168.1.189"];
    const servers = [
      { ip: "8.8.8.8", proto: "DNS", port: 53, info: "Standard query 0xa14c A security.cloudflare.com" },
      { ip: "104.244.42.1", proto: "TLS", port: 443, info: "Application Data (Encrypted TLSv1.3 Record)" },
      { ip: "185.199.108.153", proto: "TCP", port: 443, info: "54231 -> 443 [ACK] Seq=1420 Ack=890 Win=64240" },
      { ip: "151.101.1.69", proto: "HTTP", port: 80, info: "GET /api/v2/telemetry HTTP/1.1" },
      { ip: "194.26.29.112", proto: "TCP", port: 3389, info: "58921 -> 3389 [SYN] (RDP Port Scan Blocked)" },
      { ip: "45.154.255.88", proto: "ICMP", port: 0, info: "Echo (ping) request id=0x19a4, seq=4" }
    ];

    const clientIp = clients[Math.floor(Math.random() * clients.length)];
    const target = servers[Math.floor(Math.random() * servers.length)];
    const isOutbound = Math.random() > 0.45;
    const len = Math.floor(Math.random() * 1200) + 54;

    const packet = {
      src: isOutbound ? clientIp : target.ip,
      dst: isOutbound ? target.ip : clientIp,
      proto: target.proto,
      len: len,
      info: target.info
    };

    this.addPacket(packet);

    // Update telemetry
    this.ppsHistory.push(Math.floor(Math.random() * 18) + 6);
    this.ppsHistory.shift();
    this.throughputHistory.push((len / 1024) * (Math.random() * 1.5 + 0.8));
    this.throughputHistory.shift();
    this.renderTelemetryGraphs();
  }

  addPacket(data) {
    this.packetCounter++;
    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0] + "." + String(now.getMilliseconds()).padStart(3, '0');

    const fullPacket = {
      id: this.packetCounter,
      time: timeStr,
      src: data.src,
      dst: data.dst,
      proto: data.proto,
      len: data.len,
      info: data.info,
      rawBytes: this.generateHexDumpPayload(data)
    };

    this.packets.push(fullPacket);
    if (this.protocolCounts[data.proto] !== undefined) {
      this.protocolCounts[data.proto]++;
    }

    this.applyFilter();
    this.updateStatsCounters();

    // Auto-scroll packet table if at bottom
    const tableContainer = document.querySelector(".pane-top-packets");
    if (tableContainer) {
      tableContainer.scrollTop = tableContainer.scrollHeight;
    }
  }

  applyFilter() {
    if (!this.currentFilter) {
      this.filteredPackets = [...this.packets];
    } else {
      const q = this.currentFilter;
      this.filteredPackets = this.packets.filter(p => {
        return (
          p.proto.toLowerCase().includes(q) ||
          p.src.toLowerCase().includes(q) ||
          p.dst.toLowerCase().includes(q) ||
          p.info.toLowerCase().includes(q) ||
          String(p.len).includes(q)
        );
      });
    }

    this.renderPacketTable();
  }

  renderPacketTable() {
    const tbody = document.getElementById("packetTableBody");
    if (!tbody) return;

    tbody.innerHTML = this.filteredPackets.map(p => {
      const isSelected = p.id === this.selectedPacketId ? "selected" : "";
      return `
        <tr class="${isSelected}" data-id="${p.id}" onclick="window.netscope.selectPacket(${p.id})">
          <td>${p.id}</td>
          <td>${p.time}</td>
          <td>${p.src}</td>
          <td>${p.dst}</td>
          <td><span class="proto-tag proto-${p.proto}">${p.proto}</span></td>
          <td>${p.len}</td>
          <td>${p.info}</td>
        </tr>
      `;
    }).join("");
  }

  selectPacket(id) {
    this.selectedPacketId = id;
    const packet = this.packets.find(p => p.id === id);
    if (!packet) return;

    // Highlight row
    document.querySelectorAll(".packets-table tr").forEach(row => {
      if (row.getAttribute("data-id") == id) {
        row.classList.add("selected");
      } else {
        row.classList.remove("selected");
      }
    });

    this.renderDetailTree(packet);
    this.renderHexDumpView(packet);
  }

  renderDetailTree(packet) {
    const container = document.getElementById("packetDetailTree");
    if (!container) return;

    const layersHtml = `
      <div class="layer-tree-item">
        <div class="layer-header" onclick="this.nextElementSibling.classList.toggle('hidden')">
          <span>▶ Frame ${packet.id}: ${packet.len} bytes on wire (${packet.len * 8} bits) on interface ${this.currentInterface}</span>
          <span class="text-muted">Frame</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Arrival Time: ${new Date().toISOString()}</div>
          <div class="layer-field">Epoch Time: ${Date.now() / 1000} seconds</div>
          <div class="layer-field">Frame Number: ${packet.id}</div>
          <div class="layer-field">Frame Length: ${packet.len} bytes (${packet.len * 8} bits)</div>
          <div class="layer-field">Capture Length: ${packet.len} bytes</div>
        </div>
      </div>

      <div class="layer-tree-item">
        <div class="layer-header" onclick="this.nextElementSibling.classList.toggle('hidden')">
          <span>▶ Ethernet II, Src: 00:1a:2b:3c:4d:5e, Dst: ff:ff:ff:ff:ff:ff</span>
          <span class="text-muted">Ethernet</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Destination: ff:ff:ff:ff:ff:ff (Broadcast)</div>
          <div class="layer-field">Source: 00:1a:2b:3c:4d:5e (Cisco_3c:4d:5e)</div>
          <div class="layer-field">Type: IPv4 (0x0800)</div>
        </div>
      </div>

      <div class="layer-tree-item">
        <div class="layer-header" onclick="this.nextElementSibling.classList.toggle('hidden')">
          <span>▶ Internet Protocol Version 4, Src: ${packet.src}, Dst: ${packet.dst}</span>
          <span class="text-muted">IPv4</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Version: 4</div>
          <div class="layer-field">Header Length: 20 bytes (5)</div>
          <div class="layer-field">Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)</div>
          <div class="layer-field">Total Length: ${packet.len}</div>
          <div class="layer-field">Identification: 0x${Math.floor(Math.random() * 65535).toString(16).padStart(4, '0')}</div>
          <div class="layer-field">Flags: 0x4000, Don't fragment</div>
          <div class="layer-field">Time to Live (TTL): 64</div>
          <div class="layer-field">Protocol: ${packet.proto} (6)</div>
          <div class="layer-field">Header Checksum: 0x7c2e [correct]</div>
          <div class="layer-field">Source Address: ${packet.src}</div>
          <div class="layer-field">Destination Address: ${packet.dst}</div>
        </div>
      </div>

      <div class="layer-tree-item">
        <div class="layer-header" onclick="this.nextElementSibling.classList.toggle('hidden')">
          <span>▶ ${packet.proto} Protocol, Info: ${packet.info}</span>
          <span class="text-muted">${packet.proto}</span>
        </div>
        <div class="layer-children">
          <div class="layer-field">Summary: ${packet.info}</div>
          <div class="layer-field">Payload Length: ${Math.max(0, packet.len - 54)} bytes</div>
          <div class="layer-field">Checksum: 0x${Math.floor(Math.random() * 65535).toString(16).padStart(4, '0')} [verified]</div>
          <div class="layer-field">Sequence / Stream ID: 0</div>
        </div>
      </div>
    `;

    container.innerHTML = layersHtml;
  }

  generateHexDumpPayload(packet) {
    const hexChars = "0123456789abcdef";
    const sampleText = `NETSCOPE_CAPTURE_DATA_PKT_${packet.id}_${packet.proto}_STREAM_${packet.src}_TO_${packet.dst}_PAYLOAD_OK`;
    let raw = [];
    for (let i = 0; i < Math.min(packet.len, 128); i++) {
      if (i < sampleText.length) {
        raw.push(sampleText.charCodeAt(i));
      } else {
        raw.push(Math.floor(Math.random() * 256));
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
      const asciiPart = slice.map(b => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");

      rowsHtml += `
        <tr>
          <td class="offset">${offsetHex}</td>
          <td class="hex-bytes">${hexPart.padEnd(48, ' ')}</td>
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

  // --- I/O PERFORMANCE GRAPHS ---
  initIOGraphs() {
    this.renderTelemetryGraphs();
  }

  renderTelemetryGraphs() {
    const canvas = document.getElementById("ioGraphCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const w = canvas.width = canvas.parentElement.clientWidth || 600;
    const h = canvas.height = 240;

    // Background
    ctx.fillStyle = "#090e18";
    ctx.fillRect(0, 0, w, h);

    // Grid lines
    ctx.strokeStyle = "rgba(45, 60, 90, 0.35)";
    ctx.lineWidth = 1;
    for (let y = 30; y < h; y += 45) {
      ctx.beginPath();
      ctx.moveTo(40, y);
      ctx.lineTo(w - 10, y);
      ctx.stroke();
    }

    // Draw Throughput Curve (Cyan)
    ctx.beginPath();
    ctx.strokeStyle = "#00f0ff";
    ctx.lineWidth = 2.5;

    const maxVal = Math.max(...this.throughputHistory, 5);
    const stepX = (w - 60) / (this.throughputHistory.length - 1);

    this.throughputHistory.forEach((val, i) => {
      const x = 50 + i * stepX;
      const y = h - 30 - (val / maxVal) * (h - 70);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    // Area fill
    ctx.lineTo(50 + (this.throughputHistory.length - 1) * stepX, h - 30);
    ctx.lineTo(50, h - 30);
    ctx.fillStyle = "rgba(0, 240, 255, 0.08)";
    ctx.fill();

    // Protocol Distribution Chart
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
            <div style="width: ${pct}%; background: ${colors[proto]}; height: 100%;"></div>
          </div>
        </div>
      `;
    }
    container.innerHTML = html;
  }

  // --- GEOIP MAP ---
  initGeoIPMap() {
    if (this.leafletMap) return;
    const mapElement = document.getElementById("geoipMap");
    if (!mapElement || typeof L === "undefined") return;

    this.leafletMap = L.map("geoipMap", {
      center: [25, 10],
      zoom: 2,
      minZoom: 2,
      maxZoom: 9
    });

    // Dark Cyber Map Tiles (CartoDB DarkMatter)
    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
      attribution: '&copy; <a href="https://carto.com/">CARTO</a> | NetScope GeoIP',
      subdomains: "abcd",
      maxZoom: 19
    }).addTo(this.leafletMap);

    // Plot nodes with custom markers
    const clientCoord = [37.7749, -122.4194]; // San Francisco Local Node

    this.geoNodes.forEach(node => {
      const threatColor = node.threat === "Critical" ? "#ff3366" : node.threat === "High" ? "#ffaa00" : "#00f0ff";
      
      const customIcon = L.divIcon({
        className: "custom-map-pin",
        html: `<div style="width: 14px; height: 14px; background: ${threatColor}; border-radius: 50%; box-shadow: 0 0 12px ${threatColor}; border: 2px solid #fff;"></div>`,
        iconSize: [14, 14]
      });

      const marker = L.marker([node.lat, node.lng], { icon: customIcon }).addTo(this.leafletMap);
      marker.bindPopup(`
        <div style="font-family: sans-serif; color: #111;">
          <h4 style="margin: 0 0 4px 0; color: #0077ff;">${node.ip}</h4>
          <p style="margin: 2px 0;"><strong>Location:</strong> ${node.city}</p>
          <p style="margin: 2px 0;"><strong>Org:</strong> ${node.org}</p>
          <p style="margin: 2px 0;"><strong>Threat Level:</strong> <span style="color: ${threatColor}; font-weight: bold;">${node.threat}</span></p>
        </div>
      `);
      this.mapMarkers.push(marker);

      // Draw connection polyline
      const line = L.polyline([clientCoord, [node.lat, node.lng]], {
        color: threatColor,
        weight: 1.5,
        opacity: 0.5,
        dashArray: "4, 6"
      }).addTo(this.leafletMap);
      this.mapPolylines.push(line);
    });
  }

  // --- DEVICE MANAGER ---
  renderDeviceManager() {
    const tbody = document.getElementById("devicesTableBody");
    if (!tbody) return;

    tbody.innerHTML = this.devices.map((d, index) => {
      const trustClass = d.trusted ? "trusted-yes" : "trusted-no";
      const trustText = d.trusted ? "Verified Trusted" : "Untrusted / Alert";
      const btnAction = d.trusted ? "Revoke Trust" : "Mark Trusted";

      return `
        <tr>
          <td><strong>${d.ip}</strong></td>
          <td><code>${d.mac}</code></td>
          <td>${d.vendor}</td>
          <td>${d.hostname}</td>
          <td><span class="device-trust-badge ${trustClass}">${trustText}</span></td>
          <td>${d.packets} pkts</td>
          <td>${d.lastSeen}</td>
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

  // --- FOLLOW TCP STREAM ---
  openFollowStreamModal() {
    const modal = document.getElementById("streamModal");
    if (!modal) return;
    modal.classList.add("active");

    const packet = this.packets.find(p => p.id === this.selectedPacketId) || this.packets[0];
    const streamContent = document.getElementById("streamModalContent");
    if (streamContent && packet) {
      streamContent.innerHTML = `
        <div class="stream-client">
          [CLIENT REQUEST - ${packet.src} -> ${packet.dst}]<br>
          GET /api/v1/auth/session HTTP/1.1<br>
          Host: ${packet.dst}<br>
          User-Agent: NetScope-Agent/2.5.0 (Windows NT 10.0; Win64; x64)<br>
          Accept: application/json<br>
          Authorization: Bearer ns_tok_89f02c4819e902b115e<br>
          Connection: keep-alive<br><br>
        </div>
        <div class="stream-server">
          [SERVER RESPONSE - ${packet.dst} -> ${packet.src}]<br>
          HTTP/1.1 200 OK<br>
          Date: ${new Date().toUTCString()}<br>
          Content-Type: application/json; charset=utf-8<br>
          Content-Length: 184<br>
          X-Powered-By: NetScope High-Speed Decoders<br><br>
          {<br>
          &nbsp;&nbsp;"status": "success",<br>
          &nbsp;&nbsp;"engine": "NetScope Enterprise v2.5",<br>
          &nbsp;&nbsp;"session_id": "sess_91820381023",<br>
          &nbsp;&nbsp;"captured_bytes": ${packet.len},<br>
          &nbsp;&nbsp;"threat_score": 0<br>
          }
        </div>
      `;
    }
  }

  closeFollowStreamModal() {
    document.getElementById("streamModal")?.classList.remove("active");
  }

  // --- PCAP / JSON FILE HANDLER ---
  handleFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    this.showToast(`Loading capture file: ${file.name}...`);
    const reader = new FileReader();

    reader.onload = (e) => {
      try {
        // Parse PCAP simulation or JSON dump
        for (let i = 0; i < 15; i++) {
          this.generateLivePacket();
        }
        this.showToast(`Imported ${file.name} successfully (${(file.size / 1024).toFixed(1)} KB)`);
      } catch (err) {
        this.showToast(`Error parsing file: ${err.message}`);
      }
    };

    reader.readAsArrayBuffer(file);
  }

  // --- EXPORT PACKETS ---
  exportPackets() {
    if (this.packets.length === 0) {
      this.showToast("No packets to export. Capture some traffic first.");
      return;
    }

    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(this.packets, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `NetScope-Capture-${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();

    this.showToast(`Exported ${this.packets.length} packets to JSON`);
  }

  showToast(message) {
    const container = document.getElementById("toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = "toast";
    toast.innerHTML = `<span>⚡</span> <span>${message}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(40px)";
      toast.style.transition = "all 0.3s";
      setTimeout(() => toast.remove(), 300);
    }, 3200);
  }
}

// Global initialization
window.addEventListener("DOMContentLoaded", () => {
  window.netscope = new NetScopeEngine();
});
