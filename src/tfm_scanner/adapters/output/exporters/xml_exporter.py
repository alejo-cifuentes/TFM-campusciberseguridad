import xml.etree.ElementTree as ET
from xml.dom import minidom
from ....core.ports.exporter import ExporterPort
from ....core.models.scan import ScanResult

class XMLExporter(ExporterPort):
    def export(self, scan_result: ScanResult) -> str:
        root = ET.Element("ScanResult")
        root.set("id", scan_result.id)
        root.set("timestamp", scan_result.timestamp.isoformat())
        root.set("target_range", scan_result.target_range)

        hosts_element = ET.SubElement(root, "Hosts")
        for host in scan_result.hosts:
            host_element = ET.SubElement(hosts_element, "Host")
            host_element.set("ip", host.ip)
            if host.mac:
                host_element.set("mac", host.mac)
            if host.os_family:
                host_element.set("os_family", host.os_family)
            if host.response_time is not None:
                host_element.set("response_time", str(host.response_time))

            ports_element = ET.SubElement(host_element, "Ports")
            for port in host.open_ports:
                port_element = ET.SubElement(ports_element, "Port")
                port_element.set("number", str(port.number))
                port_element.set("protocol", port.protocol)
                port_element.set("state", port.state)
                if port.service:
                    port_element.set("service", port.service)
                if port.version:
                    port_element.set("version", port.version)

        # Hacer que el XML sea legible con indentaciones
        xml_string = ET.tostring(root, encoding="utf-8")
        parsed = minidom.parseString(xml_string)
        return parsed.toprettyxml(indent="  ")
