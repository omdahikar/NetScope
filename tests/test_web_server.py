import asyncio
import unittest
from scapy.all import Ether, IP, TCP
from netscope.web_server import create_app, _serialize_packet
from netscope.core.parser import parse_packet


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
        self.assertEqual(serialized["rawBytes"], list(bytes(pkt)))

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


if __name__ == "__main__":
    unittest.main()
