# NetScope: A Real-Time Network Traffic Analyzer

NetScope is a modern, cross-platform network analysis tool built with Python. It aims to provide a clean, intuitive, and powerful interface for network diagnostics, security analysis, and educational purposes.

## Features (Core Implementation)

* **Live Packet Capture:** Sniff packets in real-time from any network interface.
* **Multi-Threaded Architecture:** A responsive UI that never freezes, even under heavy network load.
* **Detailed Protocol Analysis:** Deep inspection of packet layers (Ethernet, IP, TCP, UDP, etc.).
* **Classic Layout:** Familiar 3-pane view for packet lists, details, and raw bytes.

## Setup & Installation

1.  **Clone the repository:**
    ```bash
    git clone <your-repo-url>
    cd NetScope
    ```

2.  **Create a virtual environment:**
    ```bash
    python -m venv venv
    source venv/bin/activate  # On Windows: venv\Scripts\activate
    ```

3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

## How to Run

Ensure you run the application with administrative privileges, as packet sniffing requires low-level access to network interfaces.

**On Linux/macOS:**
```bash
sudo python main.py