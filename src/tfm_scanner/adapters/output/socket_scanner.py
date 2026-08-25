import socket
import concurrent.futures
from typing import List, Optional
from ...core.ports.scanner import ScannerPort
from ...core.models.host import Host
from ...core.models.port import Port

class SocketScanner(ScannerPort):
    """Adaptador de escaneo basado en sockets estándar de Python.
    No requiere privilegios de root (sudo) y actúa como motor alternativo."""

    def ping_sweep(self, target_range: str, technique: str = "TCP") -> List[Host]:
        # Como no tenemos root, el ping ARP o ICMP fallará.
        # Haremos un ping de barrido mediante TCP Connect al puerto 80/443 sobre las IPs estimadas.
        import ipaddress
        discovered_hosts = []
        
        try:
            network = ipaddress.IPv4Network(target_range, strict=False)
            ips = [str(ip) for ip in network.hosts()]
        except ValueError:
            ips = [target_range]

        def check_ip(ip: str) -> Optional[Host]:
            for port in [80, 443, 22, 135, 445]:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.3)
                        result = s.connect_ex((ip, port))
                        if result == 0:
                            return Host(ip=ip)
                except Exception:
                    pass
            return None

        # Paralelizar la comprobación de IPs en la subred
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            results = executor.map(check_ip, ips)
            for res in results:
                if res:
                    discovered_hosts.append(res)

        return discovered_hosts

    def port_scan(self, ip: str, ports: List[int], technique: str = "TCP") -> List[Port]:
        # Implementa TCP Connect Scan (completa el handshake)
        open_ports = []

        def scan_port(port_num: int) -> Optional[Port]:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(1.0)
                    result = s.connect_ex((ip, port_num))
                    if result == 0:
                        # Puerto abierto
                        return Port(number=port_num, protocol="TCP", state="open")
            except Exception:
                pass
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
            results = executor.map(scan_port, ports)
            for res in results:
                if res:
                    open_ports.append(res)

        return open_ports

    def os_fingerprint(self, ip: str) -> Optional[str]:
        # Sin privilegios de root para inspeccionar TTLs crudos, intentamos deducir a través de banners
        # de puertos típicos (ej: 22 ssh o HTTP Server header)
        for port in [22, 80, 443]:
            banner = self.banner_grab(ip, port)
            if banner:
                banner_lower = banner.lower()
                if "ubuntu" in banner_lower or "debian" in banner_lower or "linux" in banner_lower:
                    return "Linux (Deducido por Banner)"
                if "iis" in banner_lower or "microsoft" in banner_lower:
                    return "Windows (Deducido por Banner)"
        return "Desconocido (Requiere Root para TTL Fingerprinting)"

    def banner_grab(self, ip: str, port: int) -> Optional[str]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.5)
                s.connect((ip, port))
                s.sendall(b"\r\n")
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                return banner if banner else None
        except Exception:
            return None

    def http_header_evaluate(self, ip: str, port: int) -> Optional[str]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.5)
                s.connect((ip, port))
                request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
                s.sendall(request.encode('utf-8'))
                response = s.recv(2048).decode('utf-8', errors='ignore')
                for line in response.splitlines():
                    if line.lower().startswith("server:"):
                        return line
                return "HTTP Disponible"
        except Exception:
            return None
