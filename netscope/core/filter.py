"""
Implements a robust display filter engine with aliases, compound expressions,
protocol keywords, and numeric/string operator evaluation.
"""
import operator
import re
from scapy.packet import Packet

# Ordered longest-first so '>=' and '<=' match before '>' and '<'
OPERATORS = [
    ('==', operator.eq),
    ('!=', operator.ne),
    ('>=', operator.ge),
    ('<=', operator.le),
    ('>', operator.gt),
    ('<', operator.lt),
    (' contains ', operator.contains),
]

# Aliases for user-friendly filter fields mapped to their Scapy equivalents
FIELD_ALIASES = {
    'ip.addr': ('IP.src', 'IP.dst', 'IPv6.src', 'IPv6.dst'),
    'ip.src': ('IP.src', 'IPv6.src'),
    'ip.dst': ('IP.dst', 'IPv6.dst'),
    'ip.proto': ('IP.proto',),
    'tcp.port': ('TCP.sport', 'TCP.dport'),
    'udp.port': ('UDP.sport', 'UDP.dport'),
    'port': ('TCP.sport', 'TCP.dport', 'UDP.sport', 'UDP.dport'),
    'eth.addr': ('Ether.src', 'Ether.dst'),
    'tcp.srcport': ('TCP.sport',),
    'tcp.dstport': ('TCP.dport',),
    'udp.srcport': ('UDP.sport',),
    'udp.dstport': ('UDP.dport',),
}

PROTOCOL_KEYWORDS = {
    'tcp': 'TCP',
    'udp': 'UDP',
    'arp': 'ARP',
    'icmp': 'ICMP',
    'dns': 'DNS',
    'ip': 'IP',
    'ipv6': 'IPv6',
    'eth': 'Ether',
    'ether': 'Ether',
}


def get_packet_field(packet: Packet, field_str: str):
    """
    Safely retrieves a field from a Scapy packet.
    Handles case-insensitivity for the layer name.
    Example: 'IP.src' or 'tcp.dport'
    """
    try:
        layer_name, field_name = field_str.split('.', 1)
        layer_key = layer_name.upper()
        if layer_key == 'IPV6':
            layer_key = 'IPv6'
        elif layer_key == 'ETHER':
            layer_key = 'Ether'
        layer = packet.getlayer(layer_key)

        if layer and hasattr(layer, field_name):
            return getattr(layer, field_name)
        return None
    except Exception:
        return None


def _compare_values(packet_val, value_str: str, op_func) -> bool:
    if op_func is operator.contains:
        return value_str.lower() in str(packet_val).lower()

    # Try numeric comparison when both values represent numbers
    try:
        p_num = float(packet_val)
        v_num = float(value_str)
        return op_func(p_num, v_num)
    except (TypeError, ValueError):
        return op_func(str(packet_val).lower(), value_str.lower())


def _compile_single_clause(clause: str):
    clause = clause.strip()
    if not clause:
        return lambda packet: True

    lower_clause = clause.lower()

    # Standalone protocol keywords: tcp, udp, arp, icmp, dns, http, ip, ipv6
    if lower_clause == 'http':
        def http_filter(packet: Packet):
            if packet.haslayer('TCP'):
                tcp = packet.getlayer('TCP')
                if tcp.sport == 80 or tcp.dport == 80:
                    return True
                raw = bytes(tcp.payload)
                return raw.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"HTTP/"))
            return False
        return http_filter

    if lower_clause in PROTOCOL_KEYWORDS:
        layer_name = PROTOCOL_KEYWORDS[lower_clause]
        return lambda packet, ln=layer_name: packet.haslayer(ln)

    # Check operators (longest-first)
    active_op_str, active_op_func = None, None
    for op_str, op_func in OPERATORS:
        if op_str in lower_clause if op_str == ' contains ' else op_str in clause:
            active_op_str, active_op_func = op_str, op_func
            break

    if not active_op_str:
        print(f"[Filter Error] No valid operator found in '{clause}'")
        return lambda packet: True

    if active_op_str == ' contains ':
        parts = re.split(r'\s+contains\s+', clause, maxsplit=1, flags=re.IGNORECASE)
    else:
        parts = clause.split(active_op_str, 1)

    if len(parts) != 2:
        print(f"[Filter Error] Invalid filter syntax: '{clause}'")
        return lambda packet: True

    field, value = parts
    field = field.strip().lower()
    value = value.strip().strip("'\"")

    if field in ('frame.len', 'len', 'length'):
        return lambda packet, v=value, op=active_op_func: _compare_values(len(packet), v, op)

    scapy_fields_to_check = FIELD_ALIASES.get(field, (field,))

    def filter_func(packet: Packet):
        for scapy_field in scapy_fields_to_check:
            packet_val = get_packet_field(packet, scapy_field)
            if packet_val is None:
                continue
            try:
                if _compare_values(packet_val, value, active_op_func):
                    return True
            except Exception:
                continue
        return False

    return filter_func


def compile_filter(filter_str: str):
    """
    Parses a display filter string (supporting '&&'/'and', '||'/'or',
    protocol keywords, and field expressions) and returns a predicate function.
    """
    if not filter_str or not filter_str.strip():
        return lambda packet: True

    # Support OR branches separated by || or ' or '
    or_branches = re.split(r'\s*(?:\|\||\bor\b)\s*', filter_str.strip(), flags=re.IGNORECASE)
    compiled_branches = []

    for branch in or_branches:
        and_clauses = re.split(r'\s*(?:&&|\band\b)\s*', branch.strip(), flags=re.IGNORECASE)
        compiled_clauses = [_compile_single_clause(c) for c in and_clauses if c.strip()]
        if compiled_clauses:
            compiled_branches.append(compiled_clauses)

    if not compiled_branches:
        return lambda packet: True

    def composite_filter(packet: Packet):
        return any(all(clause(packet) for clause in branch) for branch in compiled_branches)

    return composite_filter
