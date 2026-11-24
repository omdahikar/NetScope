# ⚡ NetScope — Real-Time Network Traffic Analyzer & Packet Forensics

<div align="center">

[![Live Demo](https://img.shields.io/badge/Live%20Demo-netscope--web.web.app-00f0ff?style=for-the-badge&logo=google-chrome&logoColor=black)](https://netscope-web.web.app)
[![Firebase Hosting](https://img.shields.io/badge/Hosting-Firebase-FFCA28?style=for-the-badge&logo=firebase&logoColor=black)](https://netscope-web.web.app)
[![Python Version](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![GUI Framework](https://img.shields.io/badge/GUI-PyQt6-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://riverbankcomputing.com/software/pyqt/)
[![Scapy](https://img.shields.io/badge/Engine-Scapy%202.6-red?style=for-the-badge)](https://scapy.net/)

<p align="center">
  <strong>NetScope</strong> is an enterprise-grade real-time network traffic analysis, packet sniffing, and protocol diagnostics platform. Inspect deep protocol layers, analyze live bandwidth telemetry, track connected LAN devices, and visualize global GeoIP threat vectors directly from your browser or desktop.
</p>

[🌐 **Launch Live Web Demo**](https://netscope-web.web.app) &bull; [💾 **Download Desktop Client**](https://netscope-web.web.app/#download) &bull; [📖 **Documentation**](#-setup--installation)

</div>

---

## 🌟 Key Features

### 1. 🔍 Wireshark-Compatible 3-Pane Packet Inspector
* **Synchronized Packet List:** High-speed streaming table displaying No., Timestamp, Source, Destination, Protocol badges (TCP, UDP, DNS, HTTP, TLS, ICMP, ARP), Length, and Info.
* **Hierarchical Protocol Layer Tree:** Deep layer tree inspection breaking down Frame, Ethernet II, IPv4/IPv6, TCP/UDP/ICMP, and Application payloads.
* **Synchronized Hex & ASCII Dump:** Real-time 16-byte offset byte viewer with aligned hexadecimal octets and printable characters.

### 2. 🌍 Interactive Global GeoIP Threat Map
* Live world map (powered by Leaflet / MaxMind GeoLite2) rendering remote IP endpoints, geographic coordinates, ASNs, threat ratings, and animated tracer connections.

### 3. 📊 Real-Time I/O Bandwidth Telemetry
* Live dynamic throughput graphs tracking dynamic Packets Per Second (PPS), Bandwidth Utilization (KB/s), and real-time protocol distribution breakdown.

### 4. 📡 Network Device Manager (ARP Watch)
* Automated local subnet scanner tracking connected devices by MAC address and hardware vendor (Cisco, Apple, Raspberry Pi, Intel), with custom Trust policies and rogue device alerts.

### 5. 🔄 TCP Stream Follow & Reassembly
* Complete reconstruction of bidirectional conversation streams (Client Request vs. Server Response) in human-readable ASCII or raw hex format.

### 6. 🔐 Firebase Authentication & SaaS Selling Architecture
* Live Firebase authentication supporting **Real Google OAuth**, email/password sign-in, and instant demo access.
* Commercial SaaS landing page with responsive pricing tiers (Community, Pro Security Analyst, Enterprise SOC), Google AdSense integration (`ca-pub-7804162911169489`), and Google SEO metadata / JSON-LD schemas.

---

## 🚀 Live Web Edition

The web application is deployed and live on Firebase Hosting:
* **Production URL:** [https://netscope-web.web.app](https://netscope-web.web.app)
* **Authorized ads.txt:** [https://netscope-web.web.app/ads.txt](https://netscope-web.web.app/ads.txt)
* **Google Sitemap:** [https://netscope-web.web.app/sitemap.xml](https://netscope-web.web.app/sitemap.xml)

---

## 💻 Desktop Application Setup & Installation

The desktop edition runs natively on Windows, macOS, and Linux with raw socket/Npcap driver access.

### Prerequisites
* **Python 3.10+**
* **Windows:** [Npcap](https://npcap.com/) installed with "WinPcap API-compatible mode" enabled.
* **Linux:** `libpcap-dev` (`sudo apt install libpcap-dev`)

### Installation Steps

1. **Clone the repository:**
   ```bash
   git clone https://github.com/omdahikar/NetScope.git
   cd NetScope
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # Windows:
   python -m venv venv
   .\venv\Scripts\activate

   # Linux / macOS:
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch NetScope with administrative privileges:**
   * **Windows (Run PowerShell / CMD as Administrator):**
     ```powershell
     python main.py
     ```
   * **Linux / macOS:**
     ```bash
     sudo python3 main.py
     ```

---

## 🧪 Running Unit Tests

Run the unit test suite to verify Scapy packet parsing and layer decoding:
```bash
python -m unittest discover tests
```

---

## 📁 Project Structure

```
NetScope/
├── .firebaserc                     # Firebase multi-site hosting config
├── firebase.json                   # Firebase deployment configuration
├── main.py                         # Desktop application entry point
├── requirements.txt                # Python package dependencies
├── README.md                       # Documentation & guide
├── assets/                         # Application branding & icons
│   ├── app_icon.png
│   ├── save.png
│   ├── start.png
│   └── stop.png
├── database/                       # GeoLite2 city mmdb database folder
├── netscope/                       # Core Python application modules
│   ├── app.py                      # Qt Application loop
│   ├── core/                       # Scapy capture, parser, filters, GeoIP
│   │   ├── capture.py              # Multi-threaded batch packet sniffer
│   │   ├── parser.py               # Structured protocol decoder
│   │   ├── filter.py               # BPF / query compilation engine
│   │   ├── geoip.py                # MaxMind GeoLite2 reader
│   │   ├── device_manager.py       # ARP tracker & MAC vendor resolver
│   │   └── pcap_manager.py         # PCAP file save & load
│   └── gui/                        # PyQt6 window and view implementations
│       ├── main_window.py          # 3-pane main window
│       ├── graph_window.py         # I/O throughput graph
│       ├── map_window.py           # Folium/Leaflet map window
│       └── views/                  # Table, Tree, Byte, and Device views
├── public/                         # Live Web Application Suite
│   ├── index.html                  # Landing page & in-browser NetScope app
│   ├── ads.txt                     # Google AdSense authorized sellers
│   ├── sitemap.xml                 # Google search crawler sitemap
│   ├── robots.txt                  # Search indexing directives
│   ├── css/                        # High-tech cyber dark theme & Leaflet CSS
│   ├── js/                         # Web engine & Firebase Auth
│   │   ├── netscope_engine.js      # In-browser 3-pane packet analyzer & map
│   │   └── firebase_auth.js        # Google OAuth & session management
│   └── downloads/                  # Pre-packaged desktop release zips
│       ├── NetScope-v2.5.0-Windows-x64.zip
│       ├── NetScope-v2.5.0-macOS-Universal.zip
│       ├── NetScope-v2.5.0-Linux.tar.gz
│       └── NetScope-v2.5.0-Source.zip
└── tests/                          # Automated unit test suite
    └── test_parser.py
```

---

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
