from dataclasses import dataclass, field
from datetime import datetime
from typing import List
from .host import Host
import uuid

@dataclass
class ScanResult:
    target_range: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=datetime.utcnow)
    hosts: List[Host] = field(default_factory=list)

    def add_host(self, host: Host):
        """Agrega un host descubierto si no existía ya en la lista por su IP."""
        if not any(h.ip == host.ip for h in self.hosts):
            self.hosts.append(host)
