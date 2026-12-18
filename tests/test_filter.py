import unittest
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, ARP, Raw
from netscope.core.filter import compile_filter


class TestFilter(unittest.TestCase):

    def setUp(self):
        self.tcp_pkt = Ether() / IP(src="192.168.1.45", dst="8.8.8.8") / TCP(sport=51242, dport=443)
        self.udp_dns_pkt = Ether() / IP(src="192.168.1.45", dst="1.1.1.1") / UDP(sport=53000, dport=53) / DNS(qd=DNSQR(qname="example.com"))
        self.arp_pkt = Ether() / ARP(psrc="192.168.1.10", pdst="192.168.1.1")
        self.http_pkt = Ether() / IP(src="192.168.1.45", dst="93.184.216.34") / TCP(sport=51243, dport=80) / Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

    def test_protocol_keywords(self):
        self.assertTrue(compile_filter("tcp")(self.tcp_pkt))
        self.assertFalse(compile_filter("tcp")(self.udp_dns_pkt))
        self.assertTrue(compile_filter("dns")(self.udp_dns_pkt))
        self.assertTrue(compile_filter("arp")(self.arp_pkt))
        self.assertTrue(compile_filter("http")(self.http_pkt))

    def test_ip_and_port_expressions(self):
        self.assertTrue(compile_filter("ip.addr == 8.8.8.8")(self.tcp_pkt))
        self.assertFalse(compile_filter("ip.src == 8.8.8.8")(self.tcp_pkt))
        self.assertTrue(compile_filter("ip.dst == 8.8.8.8")(self.tcp_pkt))
        self.assertTrue(compile_filter("tcp.port == 443")(self.tcp_pkt))
        self.assertTrue(compile_filter("port == 53")(self.udp_dns_pkt))

    def test_numeric_operators_and_compound(self):
        # Ensure >= and > compare numerically (443 > 80 even though '443' < '80' lexicographically)
        self.assertTrue(compile_filter("tcp.dport > 80")(self.tcp_pkt))
        self.assertTrue(compile_filter("tcp.dport >= 443")(self.tcp_pkt))
        self.assertTrue(compile_filter("tcp.dport <= 443")(self.tcp_pkt))
        self.assertFalse(compile_filter("tcp.dport < 80")(self.tcp_pkt))

        # Compound AND / OR
        self.assertTrue(compile_filter("tcp && ip.dst == 8.8.8.8")(self.tcp_pkt))
        self.assertFalse(compile_filter("udp && ip.dst == 8.8.8.8")(self.tcp_pkt))
        self.assertTrue(compile_filter("arp or dns")(self.udp_dns_pkt))
        self.assertTrue(compile_filter("arp or dns")(self.arp_pkt))


if __name__ == '__main__':
    unittest.main()
