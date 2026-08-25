from typing import List, Optional
from ..ports.scanner import ScannerPort
from ..ports.repository import RepositoryPort
from ..models.scan import ScanResult
from ..models.host import Host
import concurrent.futures

class NetworkScannerService:
    def __init__(self, scanner: ScannerPort, repository: RepositoryPort):
        self.scanner = scanner
        self.repository = repository

    def execute_scan(self, target_range: str, ports: List[int], ping_technique: str = "ARP", scan_technique: str = "SYN") -> ScanResult:
        """Coordina y ejecuta el flujo completo de escaneo, fingerprinting y persistencia."""
        scan_result = ScanResult(target_range=target_range)
        
        # 1. Barrido de red para descubrimiento de hosts activos
        discovered_hosts = self.scanner.ping_sweep(target_range, technique=ping_technique)
        
        # Si no se detectan hosts en el barrido o no se tiene root, podemos añadir la IP objetivo directamente como contingencia
        if not discovered_hosts and "/" not in target_range:
            # Si el target es una sola IP y el ping sweep no arrojó nada (p.ej. por firewalls), la agregamos
            discovered_hosts = [Host(ip=target_range)]

        # 2. Enumeración concurrente de puertos y fingerprinting por host
        def process_host(host: Host) -> Host:
            # Obtener el fingerprint de SO
            host.os_family = self.scanner.os_fingerprint(host.ip)
            
            # Escanear puertos especificados
            detected_ports = self.scanner.port_scan(host.ip, ports, technique=scan_technique)
            host.open_ports = detected_ports
            
            # Realizar banner grabbing e inspección HTTP para los puertos que están abiertos
            for port in host.open_ports:
                port.version = self.scanner.banner_grab(host.ip, port.number)
                
                # Si es un puerto web típico, evaluar cabeceras HTTP
                if port.number in [80, 443, 8080, 8000, 3000] or (port.service and "http" in port.service.lower()):
                    http_header = self.scanner.http_header_evaluate(host.ip, port.number)
                    if http_header:
                        port.version = f"{port.version or ''} | {http_header}".strip(" | ")
                        
            return host

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            scanned_hosts = list(executor.map(process_host, discovered_hosts))
            
        for host in scanned_hosts:
            scan_result.add_host(host)

        # 3. Guardar el resultado en la base de datos
        self.repository.save_scan(scan_result)
        
        return scan_result
