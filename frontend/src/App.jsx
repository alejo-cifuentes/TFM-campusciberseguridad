import React, { useState, useEffect } from 'react';

const API_BASE_URL = 'http://localhost:8000/api';

const MOCK_SCANS = [
  {
    id: "f3b2a1a8-c23d-4c3e-9087-0b1a2c3d4e5f",
    timestamp: new Date().toISOString(),
    target_range: "192.168.1.0/24",
    hosts: [
      {
        ip: "192.168.1.1",
        mac: "aa:bb:cc:dd:ee:11",
        os_family: "Dispositivo de Red (Router)",
        response_time: 0.0012,
        open_ports: [
          { number: 80, protocol: "TCP", state: "open", service: "http", version: "nginx/1.24.0" },
          { number: 443, protocol: "TCP", state: "open", service: "https", version: "nginx/1.24.0" }
        ]
      },
      {
        ip: "192.168.1.45",
        mac: "aa:bb:cc:dd:ee:22",
        os_family: "Linux (Debian/Ubuntu)",
        response_time: 0.0045,
        open_ports: [
          { number: 22, protocol: "TCP", state: "open", service: "ssh", version: "OpenSSH 9.2p1 Debian 2+deb12u2" },
          { number: 8080, protocol: "TCP", state: "open", service: "http-proxy", version: "Node.js Express | Server: Express" }
        ]
      },
      {
        ip: "192.168.1.110",
        mac: "aa:bb:cc:dd:ee:33",
        os_family: "Windows 10/11",
        response_time: 0.0125,
        open_ports: [
          { number: 135, protocol: "TCP", state: "open", service: "msrpc", version: "Microsoft Windows RPC" },
          { number: 445, protocol: "TCP", state: "open", service: "microsoft-ds", version: "Windows 10 SMBv3" },
          { number: 3389, protocol: "TCP", state: "open", service: "ms-wbt-server", version: "Microsoft Terminal Services" }
        ]
      }
    ]
  }
];

export default function App() {
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [target, setTarget] = useState('192.168.1.0/24');
  const [ports, setPorts] = useState('21,22,80,443,445,3389,8080');
  const [pingTech, setPingTech] = useState('ARP');
  const [scanTech, setScanTech] = useState('SYN');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [isSimulated, setIsSimulated] = useState(false);
  const [aiRoadmap, setAiRoadmap] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);

  // Cargar historial de escaneos
  const loadScans = async () => {
    try {
      setError(null);
      const res = await fetch(`${API_BASE_URL}/scans`);
      if (!res.ok) throw new Error('No se pudo conectar al servidor API.');
      const data = await res.json();
      setScans(data);
      if (data.length > 0 && !selectedScan) {
        setSelectedScan(data[0]);
      }
      setIsSimulated(false);
    } catch (err) {
      console.warn("Usando datos de simulación al no encontrar API corriendo:", err.message);
      // Usar datos mockeados si no hay API corriendo, garantizando UX de primera
      setScans(MOCK_SCANS);
      setSelectedScan(MOCK_SCANS[0]);
      setIsSimulated(true);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  // Lanzar nuevo escaneo
  const handleScanSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    if (isSimulated) {
      // Simular un retraso y agregar un mock
      setTimeout(() => {
        const newMock = {
          id: Math.random().toString(36).substr(2, 9),
          timestamp: new Date().toISOString(),
          target_range: target,
          hosts: [
            {
              ip: target.includes('/') ? target.replace(/\/\d+/, '.10') : target,
              mac: "00:11:22:33:44:55",
              os_family: "Linux (Simulado)",
              response_time: 0.005,
              open_ports: [
                { number: 22, protocol: "TCP", state: "open", service: "ssh", version: "OpenSSH 8.9" },
                { number: 80, protocol: "TCP", state: "open", service: "http", version: "Apache/2.4" }
              ]
            }
          ]
        };
        setScans([newMock, ...scans]);
        setSelectedScan(newMock);
        setLoading(false);
      }, 1500);
      return;
    }

    try {
      const res = await fetch(`${API_BASE_URL}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target,
          ports,
          ping_tech: pingTech,
          scan_tech: scanTech
        })
      });
      if (!res.ok) {
        const detail = await res.json();
        throw new Error(detail.detail || 'Fallo al ejecutar el escaneo.');
      }
      const data = await res.json();
      setScans([data, ...scans]);
      setSelectedScan(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  // Exportar reporte
  const handleExport = (format) => {
    if (!selectedScan) return;
    if (isSimulated) {
      alert(`Simulación: Reporte exportado en formato ${format.toUpperCase()}`);
      return;
    }
    window.open(`${API_BASE_URL}/scan/${selectedScan.id}/export?format=${format}`, '_blank');
  };

  // Generar Asesoría Táctica con IA
  const handleGenerateAIAdvisor = async () => {
    if (!selectedScan) return;
    setAiLoading(true);
    try {
      if (isSimulated) {
        setTimeout(() => {
          setAiRoadmap({
            summary: `Análisis de Inteligencia Ofensiva para sesión ${selectedScan.id}`,
            hosts_analyzed: selectedScan.hosts.length,
            engine_mode: "Local Heuristic Expert Engine",
            critical_findings: selectedScan.hosts.map(h => ({
              ip: h.ip,
              os: h.os_family,
              recommendations: h.open_ports.map(p => ({
                port: p.number,
                service: p.service || 'Desconocido',
                risk: p.number === 445 ? 'CRÍTICO' : p.number === 80 || p.number === 8080 ? 'ALTO' : 'MEDIO',
                mitre: { tech: p.number === 80 ? 'T1190' : p.number === 22 ? 'T1110.001' : 'T1046', name: 'Exploit Public Application / Brute Force' },
                action: `Auditar configuraciones y vectores en puerto ${p.number}`
              }))
            })),
            next_steps_commands: [
              `gobuster dir -u http://${selectedScan.hosts[0]?.ip || '127.0.0.1'}:80/ -w /usr/share/wordlists/dirb/common.txt`,
              `hydra -L users.txt -P rockyou.txt ssh://${selectedScan.hosts[0]?.ip || '127.0.0.1'}`,
              `nikto -h http://${selectedScan.hosts[0]?.ip || '127.0.0.1'}:80`
            ]
          });
          setAiLoading(false);
        }, 1000);
        return;
      }
      const res = await fetch(`${API_BASE_URL}/scan/${selectedScan.id}/ai-advisor`);
      if (!res.ok) throw new Error('No se pudo obtener la asesoría de IA.');
      const data = await res.json();
      setAiRoadmap(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setAiLoading(false);
    }
  };

  // Calcular métricas
  const totalHosts = selectedScan ? selectedScan.hosts.length : 0;
  const totalPorts = selectedScan ? selectedScan.hosts.reduce((acc, h) => acc + h.open_ports.length, 0) : 0;

  return (
    <div className="app-container">
      {/* Sidebar - Historial */}
      <aside className="sidebar">
        <div className="sidebar-header">
          <div className="logo">
            <span>📡</span> TFM Recon Scanner
          </div>
          <div className="logo-sub">
            Ciberseguridad Ofensiva {isSimulated && <span style={{ color: 'var(--warning)' }}>(Modo Simulado)</span>}
          </div>
        </div>

        <div className="scans-list">
          {scans.map((s) => (
            <div
              key={s.id}
              className={`scan-item ${selectedScan && selectedScan.id === s.id ? 'active' : ''}`}
              onClick={() => setSelectedScan(s)}
            >
              <div className="scan-item-target">{s.target_range}</div>
              <div className="scan-item-meta">
                <span>Hosts: {s.hosts.length}</span>
                <span>{new Date(s.timestamp).toLocaleDateString()}</span>
              </div>
            </div>
          ))}
        </div>
      </aside>

      {/* Contenido Principal */}
      <main className="main-content">
        {/* Configuración de Escaneo */}
        <form className="scan-config-card" onSubmit={handleScanSubmit}>
          <div className="config-grid">
            <div className="input-group">
              <label>Objetivo / Rango IP</label>
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="ej: 192.168.1.0/24"
                required
              />
            </div>
            <div className="input-group">
              <label>Puertos a Auditar</label>
              <input
                type="text"
                value={ports}
                onChange={(e) => setPorts(e.target.value)}
                placeholder="ej: 22,80,443"
                required
              />
            </div>
            <div className="input-group">
              <label>Técnica Host Discovery</label>
              <select value={pingTech} onChange={(e) => setPingTech(e.target.value)}>
                <option value="ARP">ARP Ping (LAN)</option>
                <option value="ICMP">ICMP Echo Request</option>
                <option value="TCP">TCP SYN Ping</option>
                <option value="UDP">UDP Ping</option>
              </select>
            </div>
            <div className="input-group">
              <label>Técnica Port Scan</label>
              <select value={scanTech} onChange={(e) => setScanTech(e.target.value)}>
                <option value="SYN">SYN Scan (Half-open)</option>
                <option value="TCP">TCP Connect Scan</option>
                <option value="ACK">ACK Scan (Firewall Check)</option>
              </select>
            </div>
          </div>

          {error && <div style={{ color: 'var(--danger)', fontSize: '0.85rem' }}>{error}</div>}

          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? 'Escaneando...' : 'Lanzar Auditoría'}
          </button>
        </form>

        {/* Detalles del Escaneo Seleccionado */}
        {selectedScan ? (
          <div>
            {/* KPIs */}
            <div className="kpis-grid">
              <div className="kpi-card">
                <span className="kpi-label">Objetivo Evaluado</span>
                <span className="kpi-value">{selectedScan.target_range}</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Hosts Activos</span>
                <span className="kpi-value indigo">{totalHosts}</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Puertos Abiertos Totales</span>
                <span className="kpi-value cyan">{totalPorts}</span>
              </div>
            </div>

            {/* Acciones de Reporte y Asesor de IA */}
            <div className="report-actions" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>Exportar Auditoría: </span>
                <button className="btn-export" onClick={() => handleExport('json')}>JSON</button>
                <button className="btn-export" onClick={() => handleExport('xml')}>XML</button>
                <button className="btn-export" onClick={() => handleExport('html')}>HTML Report</button>
              </div>
              <button 
                className="btn-export" 
                style={{ background: 'linear-gradient(135deg, #6366f1, #a855f7)', color: '#fff', fontWeight: 'bold' }}
                onClick={handleGenerateAIAdvisor}
                disabled={aiLoading}
              >
                {aiLoading ? 'Analizando con IA...' : '🧠 Generar Asesoría Táctica con IA'}
              </button>
            </div>

            {/* Panel de Asesoría de Pentesting con IA */}
            {aiRoadmap && (
              <div style={{
                margin: '1.5rem 0',
                padding: '1.25rem',
                borderRadius: '12px',
                background: 'rgba(99, 102, 241, 0.08)',
                border: '1px solid rgba(99, 102, 241, 0.3)',
                boxShadow: '0 4px 20px rgba(0,0,0,0.2)'
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                  <h3 style={{ margin: 0, fontSize: '1.1rem', color: '#a5b4fc', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <span>🛡️</span> Asesor de Pentesting Asistido por IA (MITRE ATT&CK & Next Steps)
                  </h3>
                  <span style={{ fontSize: '0.75rem', padding: '0.2rem 0.6rem', borderRadius: '20px', background: '#312e81', color: '#c7d2fe' }}>
                    {aiRoadmap.engine_mode}
                  </span>
                </div>
                <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
                  {aiRoadmap.summary} (Hosts evaluados: {aiRoadmap.hosts_analyzed})
                </p>

                {aiRoadmap.critical_findings && aiRoadmap.critical_findings.map((cf, cIdx) => (
                  <div key={cIdx} style={{ marginBottom: '1rem' }}>
                    <strong style={{ color: '#e0e7ff', fontSize: '0.9rem' }}>Host: {cf.ip} ({cf.os})</strong>
                    <div style={{ display: 'grid', gap: '0.5rem', marginTop: '0.5rem' }}>
                      {cf.recommendations && cf.recommendations.map((rec, rIdx) => (
                        <div key={rIdx} style={{
                          padding: '0.6rem 0.8rem',
                          borderRadius: '8px',
                          background: 'rgba(15, 23, 42, 0.6)',
                          borderLeft: `4px solid ${rec.risk === 'CRÍTICO' ? '#ef4444' : rec.risk === 'ALTO' ? '#f59e0b' : '#3b82f6'}`
                        }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem' }}>
                            <span style={{ fontWeight: '600', color: '#f8fafc' }}>Puerto {rec.port} ({rec.service})</span>
                            <span style={{
                              color: rec.risk === 'CRÍTICO' ? '#ef4444' : rec.risk === 'ALTO' ? '#f59e0b' : '#3b82f6',
                              fontWeight: 'bold'
                            }}>
                              Riesgo {rec.risk} | {rec.mitre?.tech || 'T1046'}
                            </span>
                          </div>
                          <div style={{ fontSize: '0.8rem', color: '#94a3b8', marginTop: '0.25rem' }}>
                            {rec.action}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}

                {aiRoadmap.next_steps_commands && aiRoadmap.next_steps_commands.length > 0 && (
                  <div style={{ marginTop: '1rem', paddingTop: '1rem', borderTop: '1px solid rgba(99, 102, 241, 0.2)' }}>
                    <div style={{ fontSize: '0.85rem', fontWeight: 'bold', color: '#a5b4fc', marginBottom: '0.5rem' }}>
                      ⚡ Comandos Sugeridos para Siguiente Fase de Pentest:
                    </div>
                    <div style={{ display: 'grid', gap: '0.35rem' }}>
                      {aiRoadmap.next_steps_commands.map((cmd, cmdIdx) => (
                        <code key={cmdIdx} style={{
                          display: 'block',
                          padding: '0.5rem 0.75rem',
                          background: '#0f172a',
                          color: '#38bdf8',
                          borderRadius: '6px',
                          fontSize: '0.8rem',
                          fontFamily: 'monospace',
                          border: '1px solid #1e293b'
                        }}>
                          $ {cmd}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Listado de Hosts */}
            <div className="hosts-section">
              {selectedScan.hosts.map((host, idx) => (
                <div key={idx} className="host-item-card">
                  <div className="host-item-header">
                    <div className="host-item-identity">
                      <span className="host-item-ip">{host.ip}</span>
                      <span className="host-item-mac">{host.mac || 'Sin dirección MAC física'}</span>
                    </div>
                    <div className="host-item-badges">
                      <span className={`badge ${
                        host.os_family && host.os_family.toLowerCase().includes('linux') ? 'linux' :
                        host.os_family && host.os_family.toLowerCase().includes('windows') ? 'windows' : 'unknown'
                      }`}>
                        {host.os_family || 'SO Indeterminado'}
                      </span>
                      <span className="badge latency">
                        Latencia: {host.response_time ? `${(host.response_time * 1000).toFixed(2)} ms` : 'N/A'}
                      </span>
                    </div>
                  </div>

                  <div className="host-item-body">
                    {host.open_ports.length > 0 ? (
                      <table className="ports-table">
                        <thead>
                          <tr>
                            <th>Puerto</th>
                            <th>Protocolo</th>
                            <th>Estado</th>
                            <th>Servicio</th>
                            <th>Banner / Versión</th>
                          </tr>
                        </thead>
                        <tbody>
                          {host.open_ports.map((port, pIdx) => (
                            <tr key={pIdx}>
                              <td><span className="badge-port">{port.number}</span></td>
                              <td>{port.protocol}</td>
                              <td><span className="badge-state open">{port.state}</span></td>
                              <td><strong>{port.service || 'desconocido'}</strong></td>
                              <td><span className="version-info">{port.version || 'Sin banner'}</span></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    ) : (
                      <div className="no-ports-found">No se detectaron puertos abiertos en esta máquina.</div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="no-selection">
            <span className="no-selection-icon">🔍</span>
            <p>Selecciona o lanza un escaneo para ver los resultados detallados.</p>
          </div>
        )}
      </main>
    </div>
  );
}
