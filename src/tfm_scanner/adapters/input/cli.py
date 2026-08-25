import click
import os
import sys
from ...core.services.scanner_service import NetworkScannerService
from ..output.scapy_scanner import ScapyScanner
from ..output.socket_scanner import SocketScanner
from ..output.sqlite_repo import SQLiteRepository
from ..output.exporters import JSONExporter, XMLExporter, HTMLExporter
from ..output.ai_pentest_advisor import AIPentestAdvisor

@click.group()
def cli():
    """Herramienta de Escaneo y Enumeración de Red - TFM Ciberseguridad Ofensiva."""
    pass

@cli.command()
@click.argument("target")
@click.option("--ports", "-p", default="21,22,23,25,80,110,135,139,443,445,3389,8080", help="Lista de puertos separados por coma o rango (ej: 1-1024).")
@click.option("--ping-tech", "-t", default="ARP", type=click.Choice(["ARP", "ICMP", "TCP", "UDP"], case_sensitive=False), help="Técnica de descubrimiento de hosts.")
@click.option("--scan-tech", "-s", default="SYN", type=click.Choice(["SYN", "TCP", "ACK"], case_sensitive=False), help="Técnica de escaneo de puertos.")
@click.option("--ai-advisor", is_flag=True, default=False, help="Genera recomendaciones tácticas y comandos de pentesting mediante el módulo de IA.")
@click.option("--export-format", "-e", type=click.Choice(["json", "xml", "html"], case_sensitive=False), help="Exportar el resultado en formato json, xml o html.")
@click.option("--output-file", "-o", help="Ruta del archivo para guardar el reporte exportado.")
@click.option("--db-path", default="sqlite:///tfm_scans.db", help="ConnectionString de SQLite para persistencia.")
def scan(target, ports, ping_tech, scan_tech, ai_advisor, export_format, output_file, db_path):
    """Realiza un escaneo de red en el rango TARGET especificado."""
    # 1. Parsear los puertos
    ports_list = []
    try:
        if "-" in ports:
            start, end = map(int, ports.split("-"))
            ports_list = list(range(start, end + 1))
        else:
            ports_list = [int(p.strip()) for p in ports.split(",")]
    except ValueError:
        click.echo("[!] Formato de puertos no válido. Use números separados por coma o un rango como 1-1024.", err=True)
        sys.exit(1)

    # 2. Elegir el motor de escaneo (Scapy si es root y está disponible, sino Socket como fallback)
    is_root = os.getuid() == 0 if hasattr(os, "getuid") else False
    if is_root:
        click.echo("[+] Ejecutando con permisos de administrador. Utilizando motor Scapy (Bajo nivel).")
        scanner = ScapyScanner()
    else:
        click.echo("[!] Advertencia: Ejecutando sin privilegios de root. Forzando motor Sockets (TCP Connect).")
        scanner = SocketScanner()
        scan_tech = "TCP"  # Forzar TCP Connect

    # 3. Inicializar repositorio y servicio de negocio
    repository = SQLiteRepository(db_path=db_path)
    service = NetworkScannerService(scanner=scanner, repository=repository)

    click.echo(f"[*] Iniciando escaneo en objetivo: {target}...")
    click.echo(f"[*] Escaneando puertos: {ports if len(ports) < 50 else f'rango de {len(ports_list)} puertos'} mediante técnica {scan_tech}...")

    try:
        scan_result = service.execute_scan(
            target_range=target,
            ports=ports_list,
            ping_technique=ping_tech,
            scan_technique=scan_tech
        )
    except Exception as e:
        click.echo(f"[!] Error durante el escaneo: {str(e)}", err=True)
        sys.exit(1)

    click.echo(f"[+] Escaneo completado con éxito. ID: {scan_result.id}")
    click.echo(f"[+] Hosts descubiertos activos: {len(scan_result.hosts)}")

    for host in scan_result.hosts:
        click.echo(f"\nHost: {host.ip} | MAC: {host.mac or 'N/A'} | SO: {host.os_family or 'Desconocido'}")
        if host.open_ports:
            click.echo("  Puertos abiertos:")
            for port in host.open_ports:
                click.echo(f"    - {port.number}/{port.protocol} ({port.state}) -> Servicio: {port.service or 'N/A'} | Versión: {port.version or 'N/A'}")
        else:
            click.echo("  No se detectaron puertos abiertos.")

    # 4. Asesoría de Pentesting asistida por IA
    if ai_advisor:
        advisor = AIPentestAdvisor()
        roadmap = advisor.generate_tactical_roadmap(scan_result)
        click.echo("\n==================================================")
        click.echo("[*] ASESOR DE PENTESTING ASISTIDO POR IA (Tactical Roadmap)")
        click.echo("==================================================")
        click.echo(f"[+] Resumen: {roadmap['summary']}")
        click.echo(f"[+] Hosts Evaluados: {roadmap['hosts_analyzed']}")
        for hf in roadmap["critical_findings"]:
            click.echo(f"\n[>] Host: {hf['ip']} (SO: {hf['os']})")
            for rec in hf["recommendations"]:
                click.echo(f"    - Puerto {rec['port']} ({rec['service']}) [Riesgo: {rec['risk']}]")
                click.echo(f"      MITRE ATT&CK: {rec['mitre']['tech']} - {rec['mitre']['name']}")
                click.echo(f"      Acción: {rec['action']}")
        if roadmap["next_steps_commands"]:
            click.echo("\n[+] Comandos Sugeridos para Siguiente Fase de Pentest:")
            for cmd in roadmap["next_steps_commands"]:
                click.echo(f"    $ {cmd}")
        click.echo("==================================================\n")

    # 5. Exportar reporte si se solicita
    if export_format:
        exporter = None
        fmt = export_format.lower()
        if fmt == "json":
            exporter = JSONExporter()
        elif fmt == "xml":
            exporter = XMLExporter()
        elif fmt == "html":
            exporter = HTMLExporter()

        if exporter:
            report_content = exporter.export(scan_result)
            if output_file:
                with open(output_file, "w", encoding="utf-8") as f:
                    f.write(report_content)
                click.echo(f"\n[+] Reporte exportado a {output_file} ({export_format.upper()})")
            else:
                # Escribir a stdout
                click.echo("\n--- REPORTE EXPORTADO ---")
                click.echo(report_content)

@cli.command()
@click.option("--host", default="127.0.0.1", help="Dirección host del servidor.")
@click.option("--port", default=8000, help="Puerto de escucha del servidor API.")
def serve(host, port):
    """Inicia el servidor API FastAPI (BFF) para la interfaz gráfica React."""
    import uvicorn
    click.echo(f"[*] Iniciando BFF API Server en http://{host}:{port}...")
    uvicorn.run("tfm_scanner.adapters.input.api.app:app", host=host, port=port, reload=True)

if __name__ == "__main__":
    cli()
