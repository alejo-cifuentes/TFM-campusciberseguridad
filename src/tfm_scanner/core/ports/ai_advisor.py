from abc import ABC, abstractmethod
from typing import Dict, Any
from ..models.scan import ScanResult

class AIAdvisorPort(ABC):
    """Puerto de salida abstracto para análisis y asesoría ofensiva asistida por IA."""
    
    @abstractmethod
    def generate_tactical_roadmap(self, scan_result: ScanResult) -> Dict[str, Any]:
        """Analiza los resultados del escaneo y genera un plan táctico de pentesting con recomendaciones y comandos."""
        pass
