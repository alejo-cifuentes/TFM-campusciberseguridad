from ....core.ports.exporter import ExporterPort
from ....core.models.scan import ScanResult

class HTMLExporter(ExporterPort):
    def export(self, scan_result: ScanResult) -> str:
        # Calcular algunas estadísticas
        total_hosts = len(scan_result.hosts)
        total_ports = sum(len(h.open_ports) for h in scan_result.hosts)
        
        # Generar filas de hosts
        hosts_html = ""
        for host in scan_result.hosts:
            ports_list_html = ""
            if not host.open_ports:
                ports_list_html = '<div class="no-ports">No se detectaron puertos abiertos</div>'
            else:
                ports_list_html = """
                <table>
                    <thead>
                        <tr>
                            <th>Puerto</th>
                            <th>Protocolo</th>
                            <th>Estado</th>
                            <th>Servicio</th>
                            <th>Versión</th>
                        </tr>
                    </thead>
                    <tbody>
                """
                for port in host.open_ports:
                    ports_list_html += f"""
                        <tr>
                            <td><span class="port-badge">{port.number}</span></td>
                            <td>{port.protocol}</td>
                            <td><span class="status-badge {port.state}">{port.state}</span></td>
                            <td><strong>{port.service or 'desconocido'}</strong></td>
                            <td><span class="version-text">{port.version or 'N/A'}</span></td>
                        </tr>
                    """
                ports_list_html += "</tbody></table>"

            os_class = "os-unknown"
            if host.os_family:
                if "linux" in host.os_family.lower():
                    os_class = "os-linux"
                elif "windows" in host.os_family.lower():
                    os_class = "os-windows"

            hosts_html += f"""
            <div class="host-card">
                <div class="host-header">
                    <div class="host-identity">
                        <h3>{host.ip}</h3>
                        <span class="mac-address">{host.mac or 'Sin dirección MAC'}</span>
                    </div>
                    <div class="host-meta">
                        <span class="os-badge {os_class}">{host.os_family or 'OS Desconocido'}</span>
                        <span class="latency-badge">{f"{host.response_time:.4f}s" if host.response_time else 'N/A'}</span>
                    </div>
                </div>
                <div class="host-body">
                    {ports_list_html}
                </div>
            </div>
            """

        html_template = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reporte de Reconocimiento de Red - TFM</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-color: #0b0f19;
            --card-bg: #111827;
            --border-color: #1f2937;
            --text-primary: #f9fafb;
            --text-secondary: #9ca3af;
            --accent-primary: #6366f1;
            --accent-secondary: #06b6d4;
            --success: #10b981;
            --danger: #ef4444;
            --warning: #f59e0b;
        }}

        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Plus Jakarta Sans', sans-serif;
            background-color: var(--bg-color);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }}

        .container {{
            max-width: 1100px;
            margin: 0 auto;
        }}

        header {{
            margin-bottom: 2.5rem;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 1.5rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}

        .brand h1 {{
            font-size: 1.8rem;
            font-weight: 700;
            background: linear-gradient(135deg, var(--accent-primary) 0%, var(--accent-secondary) 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}

        .brand p {{
            color: var(--text-secondary);
            font-size: 0.9rem;
            margin-top: 0.2rem;
        }}

        .scan-meta-pill {{
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 9999px;
            padding: 0.5rem 1.2rem;
            font-size: 0.85rem;
            color: var(--text-secondary);
            display: flex;
            gap: 1rem;
        }}

        .meta-item strong {{
            color: var(--text-primary);
        }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2.5rem;
        }}

        .stat-card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem;
            display: flex;
            flex-direction: column;
        }}

        .stat-label {{
            font-size: 0.85rem;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 0.5rem;
        }}

        .stat-value {{
            font-size: 2rem;
            font-weight: 700;
            color: var(--text-primary);
        }}

        .stat-card.accent-purple .stat-value {{ color: var(--accent-primary); }}
        .stat-card.accent-cyan .stat-value {{ color: var(--accent-secondary); }}

        h2.section-title {{
            font-size: 1.3rem;
            font-weight: 600;
            margin-bottom: 1.5rem;
            color: var(--text-primary);
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        h2.section-title::after {{
            content: '';
            flex: 1;
            height: 1px;
            background-color: var(--border-color);
        }}

        .host-list {{
            display: flex;
            flex-direction: column;
            gap: 1.5rem;
        }}

        .host-card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            overflow: hidden;
            transition: transform 0.2s ease, border-color 0.2s ease;
        }}

        .host-card:hover {{
            transform: translateY(-2px);
            border-color: #374151;
        }}

        .host-header {{
            background-color: rgba(255, 255, 255, 0.02);
            padding: 1.2rem 1.5rem;
            border-bottom: 1px solid var(--border-color);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 1rem;
        }}

        .host-identity h3 {{
            font-size: 1.15rem;
            font-weight: 600;
            color: var(--text-primary);
        }}

        .mac-address {{
            font-size: 0.8rem;
            color: var(--text-secondary);
            font-family: monospace;
        }}

        .host-meta {{
            display: flex;
            gap: 0.8rem;
            align-items: center;
        }}

        .os-badge {{
            font-size: 0.75rem;
            font-weight: 600;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            text-transform: uppercase;
        }}

        .os-linux {{
            background-color: rgba(16, 185, 129, 0.15);
            color: var(--success);
            border: 1px solid rgba(16, 185, 129, 0.3);
        }}

        .os-windows {{
            background-color: rgba(99, 102, 241, 0.15);
            color: var(--accent-primary);
            border: 1px solid rgba(99, 102, 241, 0.3);
        }}

        .os-unknown {{
            background-color: rgba(156, 163, 175, 0.15);
            color: var(--text-secondary);
            border: 1px solid rgba(156, 163, 175, 0.3);
        }}

        .latency-badge {{
            font-size: 0.75rem;
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border-color);
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            color: var(--text-secondary);
        }}

        .host-body {{
            padding: 1.5rem;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
            text-align: left;
        }}

        th {{
            color: var(--text-secondary);
            font-weight: 500;
            padding: 0.75rem 1rem;
            border-bottom: 1px solid var(--border-color);
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        td {{
            padding: 0.85rem 1rem;
            border-bottom: 1px solid rgba(255, 255, 255, 0.02);
            color: var(--text-primary);
        }}

        tr:last-child td {{
            border-bottom: none;
        }}

        .port-badge {{
            font-family: monospace;
            background-color: rgba(6, 182, 212, 0.1);
            color: var(--accent-secondary);
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            font-weight: 600;
        }}

        .status-badge {{
            font-size: 0.75rem;
            font-weight: 500;
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            text-transform: uppercase;
        }}

        .status-badge.open {{
            background-color: rgba(16, 185, 129, 0.1);
            color: var(--success);
        }}

        .status-badge.filtered {{
            background-color: rgba(245, 158, 11, 0.1);
            color: var(--warning);
        }}

        .status-badge.closed {{
            background-color: rgba(239, 68, 68, 0.1);
            color: var(--danger);
        }}

        .version-text {{
            color: var(--text-secondary);
            font-family: monospace;
            font-size: 0.85rem;
        }}

        .no-ports {{
            color: var(--text-secondary);
            font-size: 0.9rem;
            font-style: italic;
            text-align: center;
            padding: 1rem;
        }}

        footer {{
            margin-top: 4rem;
            text-align: center;
            font-size: 0.8rem;
            color: var(--text-secondary);
            border-top: 1px solid var(--border-color);
            padding-top: 1.5rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="brand">
                <h1>Reporte de Escaneo de Red</h1>
                <p>Auditoría de Reconocimiento Inicial &mdash; TFM</p>
            </div>
            <div class="scan-meta-pill">
                <div class="meta-item">ID del Escaneo: <strong>{scan_result.id[:8]}...</strong></div>
                <div class="meta-item">Fecha: <strong>{scan_result.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</strong></div>
            </div>
        </header>

        <div class="stats-grid">
            <div class="stat-card">
                <span class="stat-label">Rango Objetivo</span>
                <span class="stat-value" style="font-size: 1.5rem; line-height: 2.2rem;">{scan_result.target_range}</span>
            </div>
            <div class="stat-card accent-purple">
                <span class="stat-label">Hosts Descubiertos</span>
                <span class="stat-value">{total_hosts}</span>
            </div>
            <div class="stat-card accent-cyan">
                <span class="stat-label">Puertos Abiertos Totales</span>
                <span class="stat-value">{total_ports}</span>
            </div>
        </div>

        <h2 class="section-title">Resultados de Enumeración de Hosts</h2>
        
        <div class="host-list">
            {hosts_html}
        </div>

        <footer>
            <p>Generado automáticamente por la Herramienta de Reconocimiento TFM &copy; 2026. Trabajo de Fin de Máster.</p>
        </footer>
    </div>
</body>
</html>
"""
        return html_template
