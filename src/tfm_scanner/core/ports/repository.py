from abc import ABC, abstractmethod
from typing import List, Optional
from ..models.scan import ScanResult

class RepositoryPort(ABC):

    @abstractmethod
    def save_scan(self, scan_result: ScanResult) -> None:
        """Persiste un resultado completo de escaneo en el repositorio."""
        pass

    @abstractmethod
    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        """Recupera un escaneo del repositorio a partir de su ID."""
        pass

    @abstractmethod
    def list_scans(self) -> List[ScanResult]:
        """Obtiene una lista de todos los escaneos realizados y almacenados."""
        pass

    @abstractmethod
    def delete_scan(self, scan_id: str) -> bool:
        """Elimina un escaneo persistido por su ID."""
        pass
