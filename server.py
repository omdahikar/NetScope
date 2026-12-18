"""
Entry point for the NetScope Real-Time WebSocket & HTTP Capture Agent.
Streams live packets from hardware NICs via Scapy/Npcap and MaxMind GeoLite2
to the NetScope Web UI.
"""
import argparse
from netscope.web_server import run_server

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NetScope Real-Time Capture Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port to bind (default: 8765)")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)
