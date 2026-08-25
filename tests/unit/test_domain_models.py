import unittest
from datetime import datetime
from tfm_scanner.core.models.port import Port
from tfm_scanner.core.models.host import Host
from tfm_scanner.core.models.scan import ScanResult

class TestDomainModels(unittest.TestCase):
    def test_port_validation(self):
        p = Port(number=80, protocol="TCP", state="open", service="http")
        self.assertEqual(p.number, 80)
        self.assertEqual(p.protocol, "TCP")

        p2 = Port(number=443, protocol="tcp", state="open")
        self.assertEqual(p2.protocol, "TCP")

        with self.assertRaises(ValueError):
            Port(number=70000, protocol="TCP", state="open")

        with self.assertRaises(ValueError):
            Port(number=80, protocol="ICMP", state="open")

    def test_host_validation_and_methods(self):
        h = Host(ip="192.168.1.10", mac="aa:bb:cc:dd:ee:ff", os_family="Linux")
        self.assertEqual(h.ip, "192.168.1.10")
        
        with self.assertRaises(ValueError):
            Host(ip="999.999.999.999")

        p = Port(number=22, protocol="TCP", state="open", service="ssh")
        h.add_port(p)
        self.assertEqual(len(h.open_ports), 1)
        self.assertEqual(h.open_ports[0].number, 22)

        # Agregar duplicado
        h.add_port(p)
        self.assertEqual(len(h.open_ports), 1)

    def test_scan_result_methods(self):
        res = ScanResult(target_range="192.168.1.0/24")
        self.assertEqual(res.target_range, "192.168.1.0/24")
        self.assertIsInstance(res.timestamp, datetime)
        
        h1 = Host(ip="192.168.1.1")
        h2 = Host(ip="192.168.1.2")
        res.add_host(h1)
        res.add_host(h2)
        self.assertEqual(len(res.hosts), 2)

        # Duplicado no se añade
        res.add_host(h1)
        self.assertEqual(len(res.hosts), 2)

if __name__ == "__main__":
    unittest.main()
