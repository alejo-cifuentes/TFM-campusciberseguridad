import pytest
from fastapi.testclient import TestClient
from src.tfm_scanner.adapters.input.api.app import app, get_service, get_repository
from src.tfm_scanner.core.services.scanner_service import NetworkScannerService
from src.tfm_scanner.core.ports.scanner import ScannerPort
from src.tfm_scanner.core.ports.repository import RepositoryPort
from src.tfm_scanner.core.models.host import Host
from src.tfm_scanner.core.models.port import Port
from src.tfm_scanner.core.models.scan import ScanResult
from typing import List, Optional

# Mock Scanner y Repository para el API
class APIMockScanner(ScannerPort):
    def ping_sweep(self, target_range: str, technique: str = "ARP") -> List[Host]:
        return [Host(ip="192.168.1.15")]

    def port_scan(self, ip: str, ports: List[int], technique: str = "SYN") -> List[Port]:
        return [Port(number=80, protocol="TCP", state="open", service="http")]

    def os_fingerprint(self, ip: str) -> Optional[str]:
        return "Linux"

    def banner_grab(self, ip: str, port: int) -> Optional[str]:
        return "APIMock/1.0"

    def http_header_evaluate(self, ip: str, port: int) -> Optional[str]:
        return "Server: APIMock/1.0"


class APIMockRepository(RepositoryPort):
    def __init__(self):
        self.scans = {}

    def save_scan(self, scan_result: ScanResult) -> None:
        self.scans[scan_result.id] = scan_result

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        return self.scans.get(scan_id)

    def list_scans(self) -> List[ScanResult]:
        return list(self.scans.values())

    def delete_scan(self, scan_id: str) -> bool:
        if scan_id in self.scans:
            del self.scans[scan_id]
            return True
        return False


mock_repo = APIMockRepository()
mock_service = NetworkScannerService(scanner=APIMockScanner(), repository=mock_repo)

def override_get_repository():
    return mock_repo

def override_get_service():
    return mock_service

app.dependency_overrides[get_repository] = override_get_repository
app.dependency_overrides[get_service] = override_get_service

client = TestClient(app)

def test_api_scan_workflow():
    # 1. POST /api/scan
    payload = {
        "target": "192.168.1.0/24",
        "ports": "80,443",
        "ping_tech": "ARP",
        "scan_tech": "SYN"
    }
    response = client.post("/api/scan", json=payload)
    assert response.status_code == 202
    data = response.json()
    assert "id" in data
    assert data["target_range"] == "192.168.1.0/24"
    assert len(data["hosts"]) == 1
    assert data["hosts"][0]["ip"] == "192.168.1.15"
    assert data["hosts"][0]["open_ports"][0]["number"] == 80
    
    scan_id = data["id"]

    # 2. GET /api/scans
    list_response = client.get("/api/scans")
    assert list_response.status_code == 200
    scans_list = list_response.json()
    assert len(scans_list) == 1
    assert scans_list[0]["id"] == scan_id

    # 3. GET /api/scan/{id}
    detail_response = client.get(f"/api/scan/{scan_id}")
    assert detail_response.status_code == 200
    assert detail_response.json()["id"] == scan_id

    # 4. GET /api/scan/{id}/export (JSON)
    export_json = client.get(f"/api/scan/{scan_id}/export?format=json")
    assert export_json.status_code == 200
    assert export_json.headers["content-type"] == "application/json"
    assert export_json.json()["id"] == scan_id

    # 5. GET /api/scan/{id}/export (HTML)
    export_html = client.get(f"/api/scan/{scan_id}/export?format=html")
    assert export_html.status_code == 200
    assert "text/html" in export_html.headers["content-type"]
    assert "Reporte de Escaneo de Red" in export_html.text

    # 6. DELETE /api/scan/{id}
    del_response = client.delete(f"/api/scan/{scan_id}")
    assert del_response.status_code == 200
    assert del_response.json() == {"message": "Escaneo eliminado exitosamente"}

    # Intentar obtener de nuevo (debe dar 404)
    get_again = client.get(f"/api/scan/{scan_id}")
    assert get_again.status_code == 404
