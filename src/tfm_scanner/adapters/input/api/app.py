import os
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Query, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from ....core.services.scanner_service import NetworkScannerService
from ...output.scapy_scanner import ScapyScanner
from ...output.socket_scanner import SocketScanner
from ...output.sqlite_repo import SQLiteRepository
from ...output.exporters import JSONExporter, XMLExporter, HTMLExporter

app = FastAPI(
    title="TFM Recon Scanner BFF API",
    description="Backend-For-Frontend API para la herramienta de enumeración y escaneo de redes locales.",
    version="1.0.0"
)

# Habilitar CORS para integración con React SPA
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Modelos Pydantic para el API
class ScanRequest(BaseModel):
    target: str = Field(..., description="Rango de red u objetivo (ej: 192.168.1.0/24 o 192.168.1.5)")
    ports: str = Field("21,22,23,25,80,443,445,3389,8080", description="Puertos separados por coma o rango (ej: 1-1024)")
    ping_tech: str = Field("ARP", description="Técnica de descubrimiento: ARP, ICMP, TCP, UDP")
    scan_tech: str = Field("SYN", description="Técnica de escaneo: SYN, TCP, ACK")

class PortResponse(BaseModel):
    number: int
    protocol: str
    state: str
    service: Optional[str] = None
    version: Optional[str] = None

class HostResponse(BaseModel):
    ip: str
    mac: Optional[str] = None
    os_family: Optional[str] = None
    response_time: Optional[float] = None
    open_ports: List[PortResponse]

class ScanResultResponse(BaseModel):
    id: str
    timestamp: str
    target_range: str
    hosts: List[HostResponse]

# Dependencias internas compartidas
def get_repository() -> SQLiteRepository:
    return SQLiteRepository()

def get_service(repository: SQLiteRepository = Depends(get_repository)) -> NetworkScannerService:
    is_root = os.getuid() == 0 if hasattr(os, "getuid") else False
    scanner = ScapyScanner() if is_root else SocketScanner()
    return NetworkScannerService(scanner=scanner, repository=repository)

@app.post("/api/scan", response_model=ScanResultResponse, status_code=202)
async def launch_scan(req: ScanRequest, service: NetworkScannerService = Depends(get_service)):
    """Ejecuta un escaneo de red de forma síncrona en la API (o asíncrona si se implementara colas).
    Retorna el resultado completo del escaneo una vez finalizado."""
    
    # Parsear puertos
    ports_list = []
    try:
        if "-" in req.ports:
            start, end = map(int, req.ports.split("-"))
            ports_list = list(range(start, end + 1))
        else:
            ports_list = [int(p.strip()) for p in req.ports.split(",")]
    except ValueError:
        raise HTTPException(status_code=400, detail="Formato de puertos no válido. Use números separados por coma o rango.")

    # Si no es root, forzar técnica TCP Connect
    is_root = os.getuid() == 0 if hasattr(os, "getuid") else False
    scan_tech = req.scan_tech
    if not is_root:
        scan_tech = "TCP"

    try:
        result = service.execute_scan(
            target_range=req.target,
            ports=ports_list,
            ping_technique=req.ping_tech,
            scan_technique=scan_tech
        )
        
        # Mapear a respuesta Pydantic
        return ScanResultResponse(
            id=result.id,
            timestamp=result.timestamp.isoformat(),
            target_range=result.target_range,
            hosts=[
                HostResponse(
                    ip=h.ip,
                    mac=h.mac,
                    os_family=h.os_family,
                    response_time=h.response_time,
                    open_ports=[
                        PortResponse(
                            number=p.number,
                            protocol=p.protocol,
                            state=p.state,
                            service=p.service,
                            version=p.version
                        ) for p in h.open_ports
                    ]
                ) for h in result.hosts
            ]
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error durante el escaneo: {str(e)}")

@app.get("/api/scans", response_model=List[ScanResultResponse])
async def list_scans(repo: SQLiteRepository = Depends(get_repository)):
    """Retorna un listado de todos los escaneos guardados históricamente."""
    scans = repo.list_scans()
    
    response = []
    for s in scans:
        response.append(
            ScanResultResponse(
                id=s.id,
                timestamp=s.timestamp.isoformat(),
                target_range=s.target_range,
                hosts=[
                    HostResponse(
                        ip=h.ip,
                        mac=h.mac,
                        os_family=h.os_family,
                        response_time=h.response_time,
                        open_ports=[
                            PortResponse(
                                number=p.number,
                                protocol=p.protocol,
                                state=p.state,
                                service=p.service,
                                version=p.version
                            ) for p in h.open_ports
                        ]
                    ) for h in s.hosts
                ]
            )
        )
    return response

@app.get("/api/scan/{scan_id}", response_model=ScanResultResponse)
async def get_scan(scan_id: str, repo: SQLiteRepository = Depends(get_repository)):
    """Obtiene los detalles de un escaneo guardado por su ID."""
    s = repo.get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado.")
        
    return ScanResultResponse(
        id=s.id,
        timestamp=s.timestamp.isoformat(),
        target_range=s.target_range,
        hosts=[
            HostResponse(
                ip=h.ip,
                mac=h.mac,
                os_family=h.os_family,
                response_time=h.response_time,
                open_ports=[
                    PortResponse(
                        number=p.number,
                        protocol=p.protocol,
                        state=p.state,
                        service=p.service,
                        version=p.version
                    ) for p in h.open_ports
                ]
            ) for h in s.hosts
        ]
    )

@app.get("/api/scan/{scan_id}/export")
async def export_scan(scan_id: str, format: str = Query("json", pattern="^(json|xml|html)$"), repo: SQLiteRepository = Depends(get_repository)):
    """Exporta un reporte de escaneo en el formato solicitado (json, xml, html)."""
    s = repo.get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado.")

    if format == "json":
        exporter = JSONExporter()
        return Response(content=exporter.export(s), media_type="application/json")
    elif format == "xml":
        exporter = XMLExporter()
        return Response(content=exporter.export(s), media_type="application/xml")
    elif format == "html":
        exporter = HTMLExporter()
        return HTMLResponse(content=exporter.export(s))

@app.get("/api/scan/{scan_id}/ai-advisor")
async def get_ai_advisor(scan_id: str, repo: SQLiteRepository = Depends(get_repository)):
    """Genera recomendaciones tácticas y mapeo MITRE ATT&CK mediante el módulo de IA."""
    s = repo.get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado.")
    
    from ...output.ai_pentest_advisor import AIPentestAdvisor
    advisor = AIPentestAdvisor()
    roadmap = advisor.generate_tactical_roadmap(s)
    return roadmap

@app.delete("/api/scan/{scan_id}")
async def delete_scan(scan_id: str, repo: SQLiteRepository = Depends(get_repository)):
    """Elimina un escaneo por su ID."""
    deleted = repo.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado.")
    return {"message": "Escaneo eliminado exitosamente"}
