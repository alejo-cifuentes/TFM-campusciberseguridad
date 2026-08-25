import json
from ....core.ports.exporter import ExporterPort
from ....core.models.scan import ScanResult

class JSONExporter(ExporterPort):
    def export(self, scan_result: ScanResult) -> str:
        data = {
            "id": scan_result.id,
            "timestamp": scan_result.timestamp.isoformat(),
            "target_range": scan_result.target_range,
            "hosts": [
                {
                    "ip": host.ip,
                    "mac": host.mac,
                    "os_family": host.os_family,
                    "response_time": host.response_time,
                    "open_ports": [
                        {
                            "number": port.number,
                            "protocol": port.protocol,
                            "state": port.state,
                            "service": port.service,
                            "version": port.version
                        } for port in host.open_ports
                    ]
                } for host in scan_result.hosts
            ]
        }
        return json.dumps(data, indent=4)
