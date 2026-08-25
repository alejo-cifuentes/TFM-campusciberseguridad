import json
import xml.etree.ElementTree as ET
from src.tfm_scanner.core.models.port import Port
from src.tfm_scanner.core.models.host import Host
from src.tfm_scanner.core.models.scan import ScanResult
from src.tfm_scanner.adapters.output.exporters import JSONExporter, XMLExporter, HTMLExporter

def create_sample_scan() -> ScanResult:
    scan = ScanResult(target_range="10.0.0.0/24")
    host = Host(ip="10.0.0.5", mac="00:11:22:33:44:55", os_family="Linux", response_time=0.002)
    host.add_port(Port(number=80, protocol="TCP", state="open", service="http", version="nginx/1.18"))
    scan.add_host(host)
    return scan

def test_json_exporter():
    scan = create_sample_scan()
    exporter = JSONExporter()
    
    result_str = exporter.export(scan)
    data = json.loads(result_str)
    
    assert data["target_range"] == "10.0.0.0/24"
    assert data["id"] == scan.id
    assert len(data["hosts"]) == 1
    assert data["hosts"][0]["ip"] == "10.0.0.5"
    assert data["hosts"][0]["open_ports"][0]["number"] == 80

def test_xml_exporter():
    scan = create_sample_scan()
    exporter = XMLExporter()
    
    result_str = exporter.export(scan)
    
    # Parsear el XML resultante para comprobar su estructura
    root = ET.fromstring(result_str)
    assert root.tag == "ScanResult"
    assert root.get("target_range") == "10.0.0.0/24"
    
    hosts_node = root.find("Hosts")
    assert hosts_node is not None
    
    host_node = hosts_node.find("Host")
    assert host_node is not None
    assert host_node.get("ip") == "10.0.0.5"
    
    ports_node = host_node.find("Ports")
    assert ports_node is not None
    
    port_node = ports_node.find("Port")
    assert port_node is not None
    assert port_node.get("number") == "80"

def test_html_exporter():
    scan = create_sample_scan()
    exporter = HTMLExporter()
    
    result_str = exporter.export(scan)
    
    # Validaciones básicas del contenido HTML
    assert "<!DOCTYPE html>" in result_str
    assert "Reporte de Escaneo de Red" in result_str
    assert "10.0.0.0/24" in result_str
    assert "10.0.0.5" in result_str
    assert "nginx/1.18" in result_str
    assert "status-badge open" in result_str
