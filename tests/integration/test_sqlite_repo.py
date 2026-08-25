import pytest
from datetime import datetime
from src.tfm_scanner.core.models.port import Port
from src.tfm_scanner.core.models.host import Host
from src.tfm_scanner.core.models.scan import ScanResult
from src.tfm_scanner.adapters.output.sqlite_repo import SQLiteRepository

def test_sqlite_repository_lifecycle():
    # Usar base de datos en memoria para aislamiento absoluto en las pruebas
    repo = SQLiteRepository(db_path="sqlite:///:memory:")

    # 1. Crear datos de dominio de prueba
    scan_result = ScanResult(target_range="192.168.1.0/24")
    
    host1 = Host(ip="192.168.1.10", mac="11:22:33:44:55:66", os_family="Linux", response_time=0.005)
    host1.add_port(Port(number=80, protocol="TCP", state="open", service="http", version="Apache/2.4"))
    host1.add_port(Port(number=22, protocol="TCP", state="open", service="ssh", version="OpenSSH 8.9"))
    
    host2 = Host(ip="192.168.1.20", mac="77:88:99:aa:bb:cc", os_family="Windows", response_time=0.012)
    host2.add_port(Port(number=445, protocol="TCP", state="open", service="microsoft-ds"))

    scan_result.add_host(host1)
    scan_result.add_host(host2)

    # 2. Guardar en BD
    repo.save_scan(scan_result)

    # 3. Obtener por ID y verificar integridad
    retrieved = repo.get_scan(scan_result.id)
    assert retrieved is not None
    assert retrieved.id == scan_result.id
    assert retrieved.target_range == "192.168.1.0/24"
    assert len(retrieved.hosts) == 2

    # Verificar host 1
    h1 = next(h for h in retrieved.hosts if h.ip == "192.168.1.10")
    assert h1.mac == "11:22:33:44:55:66"
    assert h1.os_family == "Linux"
    assert h1.response_time == 0.005
    assert len(h1.open_ports) == 2
    
    p80 = next(p for p in h1.open_ports if p.number == 80)
    assert p80.service == "http"
    assert p80.version == "Apache/2.4"

    # 4. Listar escaneos
    all_scans = repo.list_scans()
    assert len(all_scans) == 1
    assert all_scans[0].id == scan_result.id

    # 5. Eliminar escaneo
    deleted = repo.delete_scan(scan_result.id)
    assert deleted is True

    # Verificar que ya no existe
    assert repo.get_scan(scan_result.id) is None
    assert len(repo.list_scans()) == 0
