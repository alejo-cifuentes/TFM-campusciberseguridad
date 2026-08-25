from typing import List, Optional
import os
import sys
import socket
from ...core.ports.scanner import ScannerPort
from ...core.models.host import Host
from ...core.models.port import Port

# Importación condicional de scapy para evitar fallos si no está instalado o requiere root
try:
    from scapy.all import Ether, ARP, IP, ICMP, TCP, UDP, srp, sr1, RandShort
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

class ScapyScanner(ScannerPort):
    def __init__(self):
        self.is_root = os.getuid() == 0 if hasattr(os, "getuid") else False

    def ping_sweep(self, target_range: str, technique: str = "ARP") -> List[Host]:
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy no está instalado o no se puede cargar en este entorno.")
        
        discovered_hosts = []

        if technique.upper() == "ARP":
            if not self.is_root:
                # Fallback o advertencia: ARP scan requiere root
                print("[!] Advertencia: El escaneo ARP requiere privilegios de root (sudo).", file=sys.stderr)
                return []
            
            # Enviar petición ARP a toda la subred
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=target_range), timeout=2, verbose=False)
            for _, rcv in ans:
                host = Host(ip=rcv.psrc, mac=rcv.hwsrc)
                discovered_hosts.append(host)
                
        elif technique.upper() == "ICMP":
            import ipaddress
            try:
                ips = [str(ip) for ip in ipaddress.IPv4Network(target_range, strict=False).hosts()]
            except ValueError:
                ips = [target_range]
                
            for ip in ips:
                packet = IP(dst=ip)/ICMP()
                reply = sr1(packet, timeout=0.5, verbose=False)
                if reply:
                    discovered_hosts.append(Host(ip=ip))
                    
        elif technique.upper() == "TCP":
            # TCP Ping: Envía un SYN a puertos comunes 80/443
            import ipaddress
            try:
                ips = [str(ip) for ip in ipaddress.IPv4Network(target_range).hosts()]
            except ValueError:
                ips = [target_range]
                
            for ip in ips:
                packet = IP(dst=ip)/TCP(dport=[80, 443], flags="S")
                reply = sr1(packet, timeout=0.5, verbose=False)
                if reply and reply.haslayer(TCP):
                    discovered_hosts.append(Host(ip=ip))
                    
        elif technique.upper() == "UDP":
            # UDP Ping: Envía UDP a puerto inusual
            import ipaddress
            try:
                ips = [str(ip) for ip in ipaddress.IPv4Network(target_range).hosts()]
            except ValueError:
                ips = [target_range]
                
            for ip in ips:
                packet = IP(dst=ip)/UDP(dport=40125)
                reply = sr1(packet, timeout=0.5, verbose=False)
                # Si retorna un error ICMP Port Unreachable (Type 3, Code 3), el host está vivo
                if reply and reply.haslayer(ICMP) and reply.getlayer(ICMP).type == 3:
                    discovered_hosts.append(Host(ip=ip))

        return discovered_hosts

    def port_scan(self, ip: str, ports: List[int], technique: str = "SYN") -> List[Port]:
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy no está instalado.")
            
        open_ports = []
        
        for port_num in ports:
            if technique.upper() == "SYN":
                if not self.is_root:
                    print("[!] SYN Scan requiere privilegios de root.", file=sys.stderr)
                    return []
                
                # SYN Scan
                packet = IP(dst=ip)/TCP(sport=RandShort(), dport=port_num, flags="S")
                reply = sr1(packet, timeout=1, verbose=False)
                
                if reply is None:
                    # Filtrado (no responde)
                    pass
                elif reply.haslayer(TCP):
                    if reply.getlayer(TCP).flags == 0x12: # SYN-ACK
                        # Enviar RST para cerrar la conexión a medio abrir
                        rst_packet = IP(dst=ip)/TCP(sport=reply[TCP].dport, dport=port_num, flags="R")
                        srp(Ether()/rst_packet, timeout=0.1, verbose=False)
                        
                        open_ports.append(Port(number=port_num, protocol="TCP", state="open"))
                    elif reply.getlayer(TCP).flags == 0x14: # RST-ACK
                        # Cerrado
                        pass
                        
            elif technique.upper() == "ACK":
                # ACK Scan para detección de firewall
                packet = IP(dst=ip)/TCP(sport=RandShort(), dport=port_num, flags="A")
                reply = sr1(packet, timeout=1, verbose=False)
                
                if reply is None:
                    # Sin respuesta -> Filtrado (firewall presente)
                    open_ports.append(Port(number=port_num, protocol="TCP", state="filtered"))
                elif reply.haslayer(TCP):
                    # Si retorna RST, el puerto no está filtrado (está abierto o cerrado)
                    if reply.getlayer(TCP).flags == 0x04 or reply.getlayer(TCP).flags == 0x14:
                        open_ports.append(Port(number=port_num, protocol="TCP", state="unfiltered"))
                elif reply.haslayer(ICMP):
                    # Si responde ICMP error, filtrado
                    open_ports.append(Port(number=port_num, protocol="TCP", state="filtered"))
                    
        return open_ports

    def os_fingerprint(self, ip: str) -> Optional[str]:
        """Detección del SO basada en TTL inicial en respuesta a un paquete ICMP Echo o TCP SYN."""
        if not SCAPY_AVAILABLE:
            return "Desconocido (Scapy no disponible)"
            
        # Intentar con ICMP Echo Request
        packet = IP(dst=ip)/ICMP()
        reply = sr1(packet, timeout=1, verbose=False)
        
        if not reply and self.is_root:
            # Si no responde a ICMP, intentar con TCP SYN a un puerto común
            packet = IP(dst=ip)/TCP(dport=80, flags="S")
            reply = sr1(packet, timeout=1, verbose=False)
            
        if reply and reply.haslayer(IP):
            ttl = reply.getlayer(IP).ttl
            if ttl <= 64:
                return f"Linux / Unix (TTL={ttl})"
            elif ttl <= 128:
                return f"Windows (TTL={ttl})"
            elif ttl <= 255:
                return f"Dispositivo de Red Cisco/Router (TTL={ttl})"
                
        return "Desconocido"

    def banner_grab(self, ip: str, port: int) -> Optional[str]:
        """Banner grabbing básico mediante conexión TCP clásica con sockets."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((ip, port))
                # Enviar una petición vacía o genérica para forzar banner de respuesta
                s.sendall(b"\r\n")
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                return banner if banner else None
        except Exception:
            return None

    def http_header_evaluate(self, ip: str, port: int) -> Optional[str]:
        """Realiza una petición HTTP GET para evaluar cabeceras Server u otras."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect((ip, port))
                request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
                s.sendall(request.encode('utf-8'))
                response = s.recv(2048).decode('utf-8', errors='ignore')
                for line in response.splitlines():
                    if line.lower().startswith("server:"):
                        return line
                return "HTTP Disponible (Cabecera Server ausente)"
        except Exception:
            return None
