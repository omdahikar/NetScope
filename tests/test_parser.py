import unittest
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, ARP, Raw
from scapy.layers.inet6 import IPv6
from netscope.core.parser import parse_packet


class TestParser(unittest.TestCase):

    def setUp(self):
        """Create sample packets for testing."""
        self.test_packet = Ether(src="00:11:22:33:44:55", dst="55:44:33:22:11:00") / \
                           IP(src="192.168.1.1", dst="8.8.8.8") / \
                           TCP(sport=12345, dport=443)

    def test_parse_packet_summary(self):
        """Test if the summary information is parsed correctly."""
        parsed = parse_packet(self.test_packet)
        self.assertIsNotNone(parsed)
        summary = parsed['summary']
        self.assertEqual(summary['source'], '192.168.1.1')
        self.assertEqual(summary['destination'], '8.8.8.8')
        self.assertEqual(summary['protocol'], 'TCP')
        self.assertEqual(summary['info'], '12345 -> 443 [S]')

    def test_parse_packet_layers(self):
        """Test if the layers are correctly identified."""
        parsed = parse_packet(self.test_packet)
        self.assertIsNotNone(parsed)
        layers = parsed['layers']
        layer_names = [layer['name'] for layer in layers]
        self.assertIn('Ethernet', layer_names)
        self.assertIn('IP', layer_names)
        self.assertIn('TCP', layer_names)

    def test_parse_http_request_and_response(self):
        """Test HTTP POST request and 200 OK response parsing."""
        req_pkt = Ether() / IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=51000, dport=80) / \
                  Raw(b"POST /api/login HTTP/1.1\r\nHost: example.com\r\n\r\n")
        parsed_req = parse_packet(req_pkt)
        self.assertEqual(parsed_req['summary']['protocol'], 'HTTP')
        self.assertEqual(parsed_req['summary']['info'], 'POST example.com/api/login')

        resp_pkt = Ether() / IP(src="93.184.216.34", dst="10.0.0.5") / TCP(sport=80, dport=51000) / \
                   Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        parsed_resp = parse_packet(resp_pkt)
        self.assertEqual(parsed_resp['summary']['protocol'], 'HTTP')
        self.assertIn('200 OK', parsed_resp['summary']['info'])

    def test_parse_dns_arp_ipv6(self):
        """Test DNS query, ARP request, and IPv6 packet parsing."""
        dns_pkt = Ether() / IP(src="192.168.1.45", dst="8.8.8.8") / UDP(sport=54321, dport=53) / \
                  DNS(rd=1, qd=DNSQR(qname="github.com"))
        parsed_dns = parse_packet(dns_pkt)
        self.assertEqual(parsed_dns['summary']['protocol'], 'DNS')
        self.assertIn('github.com', parsed_dns['summary']['info'])

        arp_pkt = Ether() / ARP(op=1, psrc="192.168.1.45", pdst="192.168.1.1")
        parsed_arp = parse_packet(arp_pkt)
        self.assertEqual(parsed_arp['summary']['protocol'], 'ARP')
        self.assertEqual(parsed_arp['summary']['source'], '192.168.1.45')
        self.assertEqual(parsed_arp['summary']['destination'], '192.168.1.1')

        v6_pkt = Ether() / IPv6(src="2001:db8::1", dst="2001:4860:4860::8888") / UDP(sport=1234, dport=53)
        parsed_v6 = parse_packet(v6_pkt)
        self.assertEqual(parsed_v6['summary']['source'], '2001:db8::1')
        self.assertEqual(parsed_v6['summary']['destination'], '2001:4860:4860::8888')


if __name__ == '__main__':
    unittest.main()
