import unittest
from scapy.all import Ether, IP, TCP
from netscope.core.parser import parse_packet

class TestParser(unittest.TestCase):

    def setUp(self):
        """Create a sample packet for testing."""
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

if __name__ == '__main__':
    unittest.main()