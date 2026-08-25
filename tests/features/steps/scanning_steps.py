from behave import given, when, then
from src.tfm_scanner.core.services.scanner_service import NetworkScannerService
from src.tfm_scanner.core.ports.scanner import ScannerPort
from src.tfm_scanner.core.ports.repository import RepositoryPort
from src.tfm_scanner.core.models.host import Host
from src.tfm_scanner.core.models.port import Port
from src.tfm_scanner.core.models.scan import ScanResult
from typing import List, Optional

# Implementación de stubs específicos para la prueba BDD
class BDDMockScanner(ScannerPort):
    def ping_sweep(self, target_range: str, technique: str = "ARP") -> List[Host]:
        if "127.0.0.1" in target_range:
            return [Host(ip="127.0.0.1")]
        return []

    def port_scan(self, ip: str, ports: List[int], technique: str = "SYN") -> List[Port]:
        results = []
        for p in ports:
            if ip == "127.0.0.1" and p == 80:
                results.append(Port(number=80, protocol="TCP", state="open", service="http"))
        return results

    def os_fingerprint(self, ip: str) -> Optional[str]:
        return "Linux"

    def banner_grab(self, ip: str, port: int) -> Optional[str]:
        return "BDD-Mock-Server/1.0"

    def http_header_evaluate(self, ip: str, port: int) -> Optional[str]:
        return "Server: BDD-Mock-Server/1.0"


class BDDMockRepository(RepositoryPort):
    def __init__(self):
        self.scans = {}

    def save_scan(self, scan_result: ScanResult) -> None:
        self.scans[scan_result.id] = scan_result

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        return self.scans.get(scan_id)

    def list_scans(self) -> List[ScanResult]:
        return list(self.scans.values())

    def delete_scan(self, scan_id: str) -> bool:
        if scan_id in self.scans:
            del self.scans[scan_id]
            return True
        return False


@given('que el motor de escaneo está inicializado en modo simulación')
def step_impl_init_scanner(context):
    context.scanner = BDDMockScanner()
    context.repository = BDDMockRepository()
    context.service = NetworkScannerService(scanner=context.scanner, repository=context.repository)

@when('el usuario solicita escanear el rango "{target}" en el puerto "{port}"')
def step_impl_run_scan(context, target, port):
    port_num = int(port)
    context.scan_result = context.service.execute_scan(
        target_range=target,
        ports=[port_num],
        ping_technique="ARP",
        scan_technique="SYN"
    )

@then('el reporte de escaneo debe contener al menos "{count}" hosts descubiertos')
def step_impl_check_host_count(context, count):
    expected_count = int(count)
    assert len(context.scan_result.hosts) >= expected_count, \
        f"Esperados al menos {expected_count} hosts, pero se obtuvieron {len(context.scan_result.hosts)}"

@then('el host "{ip}" debe tener el puerto "{port}" en estado "{state}"')
def step_impl_check_port_state(context, ip, port, state):
    port_num = int(port)
    host = next((h for h in context.scan_result.hosts if h.ip == ip), None)
    assert host is not None, f"Host {ip} no encontrado en los resultados"
    
    port_obj = next((p for p in host.open_ports if p.number == port_num), None)
    assert port_obj is not None, f"Puerto {port_num} no encontrado en el host {ip}"
    assert port_obj.state == state, f"Se esperaba estado {state}, pero se obtuvo {port_obj.state}"
