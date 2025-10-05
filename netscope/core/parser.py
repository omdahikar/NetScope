"""
Parses Scapy packet objects into a more structured and GUI-friendly format.
This version adds TCP flag display and more detailed HTTP info.
"""
import datetime
from scapy.all import Ether, IP, TCP, UDP, DNS, ICMP, ARP, Raw
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse

def parse_packet(packet) -> dict | None:
    try:
        packet_timestamp = float(packet.time)
        timestamp = datetime.datetime.fromtimestamp(packet_timestamp).strftime('%H:%M:%S.%f')
        length = len(packet)
        summary_info = packet.summary()

        src_ip, dst_ip, proto, proto_info = "N/A", "N/A", "N/A", ""

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto_num = packet[IP].proto
            proto_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
            proto = proto_map.get(proto_num, str(proto_num))
        elif ARP in packet:
             src_ip = packet[ARP].psrc
             dst_ip = packet[ARP].pdst
             proto = "ARP"

        # --- Protocol Specific Info ---
        if TCP in packet:
            # --- MODIFICATION: Add TCP Flags to the info string ---
            flags = packet[TCP].flags.flagrepr() # Gets flags as a string like 'S' or 'SA'
            proto_info = f"{packet[TCP].sport} -> {packet[TCP].dport} [{flags}]"

            # Check for HTTP traffic and extract more detail
            if (packet[TCP].sport == 80 or packet[TCP].dport == 80) and Raw in packet:
                try:
                    http_layer = HTTP(packet[TCP].payload)
                    if isinstance(http_layer, HTTPRequest):
                        proto = "HTTP"
                        # Show the HTTP method and host in the info column
                        host = http_layer.Host.decode() if http_layer.Host else ''
                        path = http_layer.Path.decode() if http_layer.Path else '/'
                        proto_info = f"GET {host}{path}"
                except Exception:
                    pass
        elif UDP in packet:
            proto_info = f"{packet[UDP].sport} -> {packet[UDP].dport}"
            if DNS in packet:
                proto = "DNS"
        elif ICMP in packet:
            proto_info = f"Type: {packet[ICMP].type} Code: {packet[ICMP].code}"

        summary_dict = {
            "timestamp": timestamp,
            "source": src_ip,
            "destination": dst_ip,
            "protocol": proto,
            "length": length,
            "info": proto_info,
            "full_summary": summary_info
        }

        # --- Detailed Layers Info ---
        layers = []
        counter = 0
        while True:
            layer = packet.getlayer(counter)
            if layer is None:
                break
            layer_info = {
                "name": layer.name,
                "fields": {field.name: str(layer.getfieldval(field.name)) for field in layer.fields_desc}
            }
            layers.append(layer_info)
            counter += 1

        return { "summary": summary_dict, "layers": layers, "raw": bytes(packet) }

    except Exception as e:
        print(f"[Parser Error] Could not parse packet: {e}")
        return None