import unittest
from typing import List, Optional
from tfm_scanner.core.ports.scanner import ScannerPort
from tfm_scanner.core.ports.repository import RepositoryPort
from tfm_scanner.core.models.host import Host
from tfm_scanner.core.models.port import Port
from tfm_scanner.core.models.scan import ScanResult
from tfm_scanner.core.services.scanner_service import NetworkScannerService

class StubScanner(ScannerPort):
    def ping_sweep(self, target_range: str, technique: str = "ARP") -> List[Host]:
        return [
            Host(ip="192.168.1.5", mac="11:22:33:44:55:66"),
            Host(ip="192.168.1.10", mac="77:88:99:aa:bb:cc")
        ]

    def port_scan(self, ip: str, ports: List[int], technique: str = "SYN") -> List[Port]:
        if ip == "192.168.1.5":
            return [Port(number=80, protocol="TCP", state="open", service="http")]
        return []

    def os_fingerprint(self, ip: str) -> Optional[str]:
        if ip == "192.168.1.5":
            return "Linux"
        return "Windows"

    def banner_grab(self, ip: str, port: int) -> Optional[str]:
        if ip == "192.168.1.5" and port == 80:
            return "Apache/2.4"
        return None

    def http_header_evaluate(self, ip: str, port: int) -> Optional[str]:
        if ip == "192.168.1.5" and port == 80:
            return "Server: Apache/2.4"
        return None

class SpyRepository(RepositoryPort):
    def __init__(self):
        self.saved_scans = []

    def save_scan(self, scan_result: ScanResult) -> None:
        self.saved_scans.append(scan_result)

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        for s in self.saved_scans:
            if s.id == scan_id:
                return s
        return None

    def list_scans(self) -> List[ScanResult]:
        return self.saved_scans

    def delete_scan(self, scan_id: str) -> bool:
        return True

class TestScannerService(unittest.TestCase):
    def test_scanner_service_execution(self):
        scanner = StubScanner()
        repository = SpyRepository()
        service = NetworkScannerService(scanner=scanner, repository=repository)

        result = service.execute_scan("192.168.1.0/24", ports=[80, 22])

        self.assertEqual(len(result.hosts), 2)
        
        host1 = next(h for h in result.hosts if h.ip == "192.168.1.5")
        self.assertEqual(host1.os_family, "Linux")
        self.assertEqual(len(host1.open_ports), 1)
        self.assertEqual(host1.open_ports[0].number, 80)
        self.assertIn("Apache/2.4", host1.open_ports[0].version)

        self.assertEqual(len(repository.saved_scans), 1)
        self.assertEqual(repository.saved_scans[0].id, result.id)

if __name__ == "__main__":
    unittest.main()
