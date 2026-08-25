from dataclasses import dataclass, field
from typing import List, Optional
from .port import Port
import re

@dataclass
class Host:
    ip: str
    mac: Optional[str] = None
    os_family: Optional[str] = None
    response_time: Optional[float] = None
    open_ports: List[Port] = field(default_factory=list)

    def __post_init__(self):
        # Validación de IPv4 estricta
        parts = self.ip.split(".")
        if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            raise ValueError(f"Dirección IP no válida: {self.ip}")

    def add_port(self, port: Port):
        """Agrega un puerto detectado al host si no existía ya en la lista."""
        if not any(p.number == port.number and p.protocol == port.protocol for p in self.open_ports):
            self.open_ports.append(port)
