
















"""
Handles saving and loading of packet capture (.pcap) files.
"""
from scapy.all import rdpcap, wrpcap, Packet
from typing import List

def save_capture(filepath: str, packets: List[Packet]):
    """
    Saves a list of Scapy packets to a .pcap file.

    Args:
        filepath (str): The path to save the file to.
        packets (List[Packet]): The list of raw Scapy packet objects to save.
    """
    if not filepath.endswith('.pcap'):
        filepath += '.pcap'
        
    try:
        # Add a filter to remove any None values from the list before saving
        valid_packets = [p for p in packets if p is not None]
        
        if not valid_packets:
            print("No valid packets to save.")
            return

        wrpcap(filepath, valid_packets)
        print(f"Capture successfully saved to {filepath}")
    except Exception as e:
        print(f"[PCAP Error] Failed to save capture file: {e}")

def load_capture(filepath: str) -> List[Packet]:
    """
    Loads packets from a .pcap file.

    Args:
        filepath (str): The path of the .pcap file to load.

    Returns:
        A list of Scapy packets.
    """
    packets = []
    try:
        packets = rdpcap(filepath)
        print(f"Successfully loaded {len(packets)} packets from {filepath}")
    except Exception as e:
        print(f"[PCAP Error] Failed to load capture file: {e}")
    return packets