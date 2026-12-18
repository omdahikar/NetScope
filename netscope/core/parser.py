"""
Parses Scapy packet objects into a more structured and GUI-friendly format.
Supports Ethernet, ARP, IPv4, IPv6, TCP, UDP, DNS, HTTP requests/responses, and ICMP.
"""
import datetime
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, ICMP, ARP, Raw
from scapy.layers.inet6 import IPv6
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse


def _decode_bytes(val, default=""):
    if val is None:
        return default
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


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
        elif IPv6 in packet:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst
            nh = packet[IPv6].nh
            proto_map = {6: 'TCP', 17: 'UDP', 58: 'ICMPv6'}
            proto = proto_map.get(nh, 'IPv6')
        elif ARP in packet:
            src_ip = packet[ARP].psrc
            dst_ip = packet[ARP].pdst
            proto = "ARP"
            op = packet[ARP].op
            if op == 1:
                proto_info = f"Who has {packet[ARP].pdst}? Tell {packet[ARP].psrc}"
            elif op == 2:
                proto_info = f"{packet[ARP].psrc} is at {packet[ARP].hwsrc}"
            else:
                proto_info = f"ARP op={op}"
        elif Ether in packet:
            src_ip = packet[Ether].src
            dst_ip = packet[Ether].dst
            proto = "Ethernet"

        # --- Protocol Specific Info ---
        if TCP in packet:
            flags = str(packet[TCP].flags)
            proto_info = f"{packet[TCP].sport} -> {packet[TCP].dport} [{flags}]"

            # Check for HTTP traffic and extract method/host/path or status
            if (packet[TCP].sport == 80 or packet[TCP].dport == 80 or Raw in packet) and bytes(packet[TCP].payload):
                try:
                    raw_payload = bytes(packet[TCP].payload)
                    if raw_payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/")):
                        http_layer = HTTP(raw_payload)
                        if http_layer.haslayer(HTTPRequest):
                            req = http_layer[HTTPRequest]
                            proto = "HTTP"
                            method = _decode_bytes(req.Method, "GET")
                            host = _decode_bytes(req.Host, "")
                            path = _decode_bytes(req.Path, "/")
                            proto_info = f"{method} {host}{path}"
                        elif http_layer.haslayer(HTTPResponse):
                            resp = http_layer[HTTPResponse]
                            proto = "HTTP"
                            code = _decode_bytes(resp.Status_Code, "200")
                            reason = _decode_bytes(resp.Reason_Phrase, "OK")
                            proto_info = f"HTTP {code} {reason}"
                except Exception:
                    pass
        elif UDP in packet:
            proto_info = f"{packet[UDP].sport} -> {packet[UDP].dport}"
            if DNS in packet:
                proto = "DNS"
                if packet.haslayer(DNSQR):
                    qname = _decode_bytes(packet[DNSQR].qname, "").rstrip(".")
                    prefix = "Query" if packet[DNS].qr == 0 else "Response"
                    proto_info = f"DNS {prefix}: {qname}"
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

        return {"summary": summary_dict, "layers": layers, "raw": bytes(packet)}

    except Exception as e:
        print(f"[Parser Error] Could not parse packet: {e}")
        return None
