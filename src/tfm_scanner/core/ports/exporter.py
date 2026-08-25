from abc import ABC, abstractmethod
from ..models.scan import ScanResult

class ExporterPort(ABC):

    @abstractmethod
    def export(self, scan_result: ScanResult) -> str:
        """Serializa y formatea el resultado del escaneo en una representación de texto
        (p. ej. JSON, XML o HTML) y la devuelve como string."""
        pass
