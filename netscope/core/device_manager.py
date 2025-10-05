"""
Manages the discovery and tracking of devices on the local network.
This version discovers devices from ANY local traffic, not just ARP.
"""
import json
import os
import ipaddress
from PyQt6.QtCore import QObject, pyqtSignal
from scapy.all import ARP, Ether, IP

class DeviceManager(QObject):
    device_updated = pyqtSignal(dict)
    new_device_alert = pyqtSignal(str, str) # mac, ip

    def __init__(self, parent=None):
        super().__init__(parent)
        self.known_devices_file = 'known_devices.json'
        self.known_macs = self._load_known_devices()
        self.session_devices = {}

    def _load_known_devices(self):
        if os.path.exists(self.known_devices_file):
            try:
                with open(self.known_devices_file, 'r') as f:
                    return set(json.load(f))
            except (json.JSONDecodeError, TypeError):
                return set()
        return set()

    def _save_known_devices(self):
        with open(self.known_devices_file, 'w') as f:
            json.dump(list(self.known_macs), f, indent=4)

    def _handle_device(self, mac, ip):
        """Internal logic to process a discovered device."""
        try:
            if not ipaddress.ip_address(ip).is_private:
                return
        except ValueError:
            return

        if mac not in self.session_devices:
            is_known = mac in self.known_macs
            status = "Known" if is_known else "New"
            
            device_info = {'mac': mac, 'ip': ip, 'status': status}
            self.session_devices[mac] = device_info
            self.device_updated.emit(device_info)

            if not is_known:
                self.new_device_alert.emit(mac, ip)
        
        elif self.session_devices[mac]['ip'] != ip:
            self.session_devices[mac]['ip'] = ip
            self.device_updated.emit(self.session_devices[mac])

    def process_packet(self, packet):
        if not packet.haslayer(Ether):
            return

        src_mac = packet[Ether].src
        src_ip = packet[IP].src if packet.haslayer(IP) else packet[ARP].psrc if packet.haslayer(ARP) else None
        if src_ip:
            self._handle_device(src_mac, src_ip)

        dst_mac = packet[Ether].dst
        dst_ip = packet[IP].dst if packet.haslayer(IP) else packet[ARP].pdst if packet.haslayer(ARP) else None
        if dst_ip:
            self._handle_device(dst_mac, dst_ip)

    def trust_device(self, mac: str):
        if mac not in self.known_macs:
            self.known_macs.add(mac)
            self._save_known_devices()
            if mac in self.session_devices:
                self.session_devices[mac]['status'] = "Known"
                self.device_updated.emit(self.session_devices[mac])
            print(f"Device {mac} is now trusted.")

    def clear_session(self):
        self.session_devices.clear()