"""
Implements a more robust display filter engine with aliases and better parsing.
"""
import operator
from scapy.packet import Packet

# Supported operators mapping string representation to function
OPERATORS = {
    '==': operator.eq,
    '!=': operator.ne,
    '>': operator.gt,
    '<': operator.lt,
    '>=': operator.ge,
    '<=': operator.le,
    'contains': operator.contains
}

# Aliases for user-friendly filter fields mapped to their Scapy equivalents
FIELD_ALIASES = {
    'ip.addr': ('IP.src', 'IP.dst'),
    'tcp.port': ('TCP.sport', 'TCP.dport'),
    'udp.port': ('UDP.sport', 'UDP.dport'),
    'eth.addr': ('Ether.src', 'Ether.dst'),
    # Add more aliases here as needed
    'ip.src': ('IP.src',),
    'ip.dst': ('IP.dst',),
    'tcp.srcport': ('TCP.sport',),
    'tcp.dstport': ('TCP.dport',),
}

def get_packet_field(packet: Packet, field_str: str):
    """
    Safely retrieves a field from a Scapy packet.
    Handles case-insensitivity for the layer name.
    Example: 'IP.src' or 'tcp.dport'
    """
    try:
        layer_name, field_name = field_str.split('.', 1)
        # Find the layer object in the packet, forcing the layer name to uppercase for Scapy
        layer = packet.getlayer(layer_name.upper())
        
        if layer and hasattr(layer, field_name):
            return getattr(layer, field_name)
        return None
    except Exception:
        return None

def compile_filter(filter_str: str):
    """
    Parses a filter string and returns a function that evaluates a packet.
    """
    if not filter_str.strip():
        return lambda packet: True  # No filter, always match

    # Find which operator is in the string for more robust parsing
    active_op_str, active_op_func = None, None
    for op_str, op_func in OPERATORS.items():
        if op_str in filter_str:
            active_op_str, active_op_func = op_str, op_func
            break
    
    if not active_op_str:
        print(f"[Filter Error] No valid operator found in '{filter_str}'")
        return lambda packet: True

    # Split into field and value based on the found operator
    parts = filter_str.split(active_op_str, 1)
    if len(parts) != 2:
        print(f"[Filter Error] Invalid filter syntax: '{filter_str}'")
        return lambda packet: True

    field, value = parts
    field = field.strip().lower()  # Standardize field to lowercase
    value = value.strip().strip("'\"")  # Remove whitespace and quotes

    # Get the tuple of Scapy fields to check from our alias mapping
    scapy_fields_to_check = FIELD_ALIASES.get(field, (field,))

    def filter_func(packet: Packet):
        # Iterate through the possible Scapy fields (e.g., both src and dst for ip.addr)
        for scapy_field in scapy_fields_to_check:
            packet_val = get_packet_field(packet, scapy_field)
            if packet_val is None:
                continue  # Field doesn't exist in this packet, try the next one

            try:
                # Compare value as a string for robust, universal matching
                if active_op_func(str(packet_val), value):
                    return True  # Match found, the packet passes the filter
            except Exception:
                continue  # Comparison failed, try next field
        
        return False  # No match found in any of the fields


    return filter_func