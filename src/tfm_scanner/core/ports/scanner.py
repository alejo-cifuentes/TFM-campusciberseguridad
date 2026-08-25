from abc import ABC, abstractmethod
from typing import List, Optional
from ..models.host import Host
from ..models.port import Port

class ScannerPort(ABC):
    
    @abstractmethod
    def ping_sweep(self, target_range: str, technique: str = "ARP") -> List[Host]:
        """Realiza un descubrimiento de hosts activos en un rango de red (p. ej. 192.168.1.0/24)
        utilizando técnicas como ARP, TCP, UDP o ICMP Ping."""
        pass

    @abstractmethod
    def port_scan(self, ip: str, ports: List[int], technique: str = "SYN") -> List[Port]:
        """Escanea un listado de puertos específicos en un host determinado
        mediante escaneos SYN, TCP Connect o ACK (para detección de firewall)."""
        pass

    @abstractmethod
    def os_fingerprint(self, ip: str) -> Optional[str]:
        """Determina de manera activa/pasiva la familia del sistema operativo del host (Linux, Windows, etc.)
        utilizando TTL y características del stack TCP/IP."""
        pass

    @abstractmethod
    def banner_grab(self, ip: str, port: int) -> Optional[str]:
        """Realiza banner grabbing conectándose al servicio para obtener la versión del software."""
        pass

    @abstractmethod
    def http_header_evaluate(self, ip: str, port: int) -> Optional[str]:
        """Evalúa las cabeceras HTTP del servicio en el puerto especificado
        para obtener datos del software y sistema operativo."""
        pass
