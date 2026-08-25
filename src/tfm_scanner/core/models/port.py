from dataclasses import dataclass
from typing import Optional

@dataclass
class Port:
    number: int
    protocol: str  # "TCP" o "UDP"
    state: str     # "open", "closed", "filtered"
    service: Optional[str] = None
    version: Optional[str] = None

    def __post_init__(self):
        if self.number < 1 or self.number > 65535:
            raise ValueError("El número de puerto debe estar entre 1 y 65535")
        if self.protocol.upper() not in ["TCP", "UDP"]:
            raise ValueError("El protocolo debe ser TCP o UDP")
        self.protocol = self.protocol.upper()
