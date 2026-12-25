import asyncio
import unittest
from scapy.all import Ether, IP, TCP
from netscope.web_server import create_app, _serialize_packet
from netscope.core.device_manager import DeviceManager
from netscope.core.parser import parse_packet
from scapy.all import ARP


class TestWebServer(unittest.TestCase):

    def test_serialize_packet_with_real_geoip(self):
        pkt = Ether(src="d0:c5:d3:58:80:7b", dst="00:1a:2b:3c:4d:5e") / \
              IP(src="10.79.35.187", dst="8.8.8.8") / \
              TCP(sport=54321, dport=443, flags="S")
        parsed = parse_packet(pkt)
        geo_cache = {}
        serialized = _serialize_packet(1, pkt, parsed, geo_cache)

        self.assertEqual(serialized["src"], "10.79.35.187")
        self.assertEqual(serialized["dst"], "8.8.8.8")
        self.assertEqual(serialized["sport"], 54321)
        self.assertEqual(serialized["dport"], 443)
        self.assertIsNone(serialized["srcGeo"])  # Private LAN IP
        self.assertIsNotNone(serialized["dstGeo"])  # Real GeoLite2 lookup
        self.assertEqual(serialized["dstGeo"]["country"], "United States")
        self.assertEqual(bytes.fromhex(serialized["rawHex"]), bytes(pkt))

    def test_app_creation_and_interfaces(self):
        loop = asyncio.new_event_loop()
        try:
            app = create_app(loop)
            state = app["state"]
            ifaces = state.get_interfaces()
            self.assertIsInstance(ifaces, list)
            self.assertGreater(len(ifaces), 0)
        finally:
            loop.close()

    def test_device_manager_ignores_broadcast_and_unspecified(self):
        dm = DeviceManager()
        arp_pkt = Ether(src="a4:83:e7:12:34:56", dst="ff:ff:ff:ff:ff:ff") / \
                  ARP(op=1, hwsrc="a4:83:e7:12:34:56", psrc="192.168.1.45", pdst="192.168.1.1")
        dm.process_packet(arp_pkt)
        zero_pkt = Ether(src="00:00:00:00:00:00", dst="ff:ff:ff:ff:ff:ff") / \
                   IP(src="0.0.0.0", dst="255.255.255.255") / TCP(sport=68, dport=67)
        dm.process_packet(zero_pkt)
        self.assertIn("a4:83:e7:12:34:56", dm.session_devices)
        self.assertNotIn("ff:ff:ff:ff:ff:ff", dm.session_devices)
        self.assertNotIn("00:00:00:00:00:00", dm.session_devices)


if __name__ == "__main__":
    unittest.main()
