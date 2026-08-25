# Trabajo de Fin de Máster (TFM) – Máster en Ciberseguridad Ofensiva
### Campus Internacional de Ciberseguridad

[![Repository](https://img.shields.io/badge/GitHub-TFM--campusciberseguridad-blue?logo=github)](https://github.com/alejo-cifuentes/TFM-campusciberseguridad)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Architecture: Hexagonal](https://img.shields.io/badge/Architecture-Hexagonal%20(Ports%20%26%20Adapters)-emerald.svg)](https://alistair.cockburn.us/hexagonal-architecture/)
[![Testing: TDD & BDD](https://img.shields.io/badge/Tests-TDD%20%7C%20BDD%20(Behave)-purple.svg)](https://github.com/behave/behave)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Este repositorio alberga la investigación, el diseño arquitectónico y la implementación práctica de una **herramienta modular de reconocimiento de red, escaneo de puertos de bajo nivel, diagnóstico de cortafuegos de estado (*Stateful Firewalls*), huella digital de sistemas operativos (*OS Fingerprinting*) y módulo de asesoría táctica asistido por Inteligencia Artificial para pentesting**.

---

## 🎥 Demostración en Vídeo del Sistema

Se incluye una grabación demostrativa en alta definición (**Full HD 1080p**) que ilustra el funcionamiento integral del sistema, la interacción con el panel de control, la ejecución de auditorías de red y la generación de recomendaciones tácticas con IA:

* **Archivo de vídeo demostrativo:** [`assets/demo.mp4`](assets/demo.mp4)

---

## Arquitectura del Sistema

El sistema implementa el patrón de **Arquitectura Hexagonal (Ports and Adapters)** junto con principios **SOLID**, garantizando el desacoplamiento total entre las reglas de negocio de red y las tecnologías de infraestructura y persistencia:

```text
                             +-------------------------------+
                             |      ADAPTADORES DE ENTRADA   |
                             |  CLI (Click)  |  FastAPI BFF  |
                             +-------------------------------+
                                             |
                                             v
                             +-------------------------------+
                             |       PUERTOS DE ENTRADA      |
                             |         ScanUseCase           |
                             +-------------------------------+
                                             |
                                             v
                             +-------------------------------+
                             |       DOMINIO CENTRAL         |
                             |  Host, Port, ScanResult       |
                             +-------------------------------+
                                             |
                                             v
                             +-------------------------------+
                             |       PUERTOS DE SALIDA       |
                             | ScannerPort | RepoPort | AIPort
                             +-------------------------------+
                                             |
                                             v
                             +-------------------------------+
                             |      ADAPTADORES DE SALIDA    |
                             | ScapyScanner | SocketScanner  |
                             | SQLiteRepo   | AIPentestAdvisor
                             +-------------------------------+
```

---

## Características Principales

1. **Descubrimiento de Activos (Host Discovery)**:
   - **ARP Ping Sweep (Capa 2)**: Inyección directa de tramas Ethernet broadcast (`0%` falsos negativos en redes LAN).
   - **ICMP Echo Sweep (Capa 3)**: Datagramas ICMP Type 8 Code 0.
   - **TCP SYN / ACK Ping (Capa 4)**: Sondas dirigidas a puertos clave (80, 443, 22).
   - **UDP Ping Sweep**: Inyección hacia puertos improbables evaluando respuestas `ICMP Port Unreachable`.

2. **Escaneo de Puertos y Diagnóstico de Cortafuegos**:
   - **SYN Stealth Scan (Half-Open)**: Evasión de registros de aplicación en el servidor sin invocar `accept()`.
   - **ACK Scan**: Ingeniería inversa de tablas de estado en cortafuegos (*Stateful Firewalls / Netfilter conntrack*).
   - **TCP Connect Scan**: Motor de respaldo *unprivileged* mediante sockets estándar del sistema operativo.

3. **OS Fingerprinting y Banner Grabbing**:
   - Inferencia de sistema operativo mediante TTL inicial de respuesta (Linux $\le 64$, Windows $\le 128$, Cisco $\le 255$) y tamaño de ventana TCP.
   - Extracción de cabeceras de servidor HTTP y banners de servicios (FTP, SSH, Nginx, Tomcat).

4. **Módulo de Inteligencia Artificial para Pentesting (`AIPentestAdvisor`)**:
   - Mapeo automatizado a la matriz **MITRE ATT&CK** (T1046, T1078, T1110, T1190, T1021).
   - Evaluación heurística de criticidad y riesgos sobre banners.
   - Generación de la **Hoja de Ruta Táctica de Pentesting (*Next-Step Commands*)** con comandos listos para ejecutar (`hydra`, `gobuster`, `nikto`, `ssh-audit`, `crackmapexec`).
   - Modo híbrido: motor local determinista (100% offline, sin requerir API keys) y modo enriquecido con LLM configurable vía `OPENAI_API_KEY` o `AI_API_KEY`.

5. **Interfaces de Usuario**:
   - **CLI interactivo**: Desarrollado con `Click`.
   - **Backend for Frontend (BFF)**: API REST asíncrona en `FastAPI`.
   - **Frontend Dashboard**: Panel web SPA en `React` + `Vite`.

---

## Instalación y Configuración

### 1. Clonar el repositorio y preparar el entorno

```bash
git clone https://github.com/alejo-cifuentes/TFM-campusciberseguridad.git
cd TFM-campusciberseguridad

# Crear entorno virtual
python3 -m venv venv
source venv/bin/activate

# Instalar dependencias
pip install -r requirements.txt
```

---

## Ejecución del Sistema en Instancia Local

### 1. Iniciar el Backend API (FastAPI BFF)
```bash
PYTHONPATH=src python3 -m tfm_scanner.main serve --host 127.0.0.1 --port 8000
```
> La API REST y documentación interactiva Swagger estarán disponibles en: `http://127.0.0.1:8000/docs`

### 2. Iniciar el Frontend Web Dashboard (React + Vite)
En una segunda terminal:
```bash
cd frontend
npm install
npm run dev
```
> El panel de control estará accesible en: `http://localhost:5173/`

---

## Uso desde Línea de Comandos (CLI)

### Escaneo básico SYN con permisos de administrador:
```bash
sudo python3 -m tfm_scanner.main scan 192.168.1.1 -p 21,22,80,443 -s SYN
```

### Escaneo con Asesor de Pentesting Asistido por IA (`--ai-advisor`):
```bash
sudo python3 -m tfm_scanner.main scan 172.20.0.10 -p 21,22,80,8080 --ai-advisor
```

### Exportar resultados a formatos estructurados (JSON, XML, HTML):
```bash
sudo python3 -m tfm_scanner.main scan 172.20.0.10 -p 80,22 -e json -o reporte.json
sudo python3 -m tfm_scanner.main scan 172.20.0.10 -p 80,22 -e html -o reporte.html
```

---

## Laboratorio Experimental Docker (Validación de Hipótesis)

El repositorio incluye un laboratorio reproducible con dos servidores en la subred aislada `172.20.0.0/24`:

* **Target Server (`172.20.0.10`)**: Expone SSH (22), FTP vsftpd (21), Nginx (80) y Tomcat (8080).
* **Firewalled Server (`172.20.0.20`)**: Implementa Netfilter/iptables con regla stateful que descarta paquetes SYN en puerto 80 (`--syn -j DROP`) y bloqueo incondicional en puerto 445 (`-j DROP`).

### Despliegue del Laboratorio:
```bash
cd docker-lab
docker-compose up --build -d
cd ..
```

### Validación del Diagnóstico de Cortafuegos (SYN vs ACK):
```bash
# Escaneo SYN (Puerto 80 aparecerá como FILTERED)
sudo python3 -m tfm_scanner.main scan 172.20.0.20 -p 22,80,445 -s SYN

# Escaneo ACK (Puerto 80 aparecerá como UNFILTERED revelando el cortafuegos de estado)
sudo python3 -m tfm_scanner.main scan 172.20.0.20 -p 22,80,445 -s ACK
```

---

## Ejecución de Pruebas Automatizadas

### Pruebas Unitarias (TDD):
```bash
PYTHONPATH=src python3 -m unittest discover -s tests/unit -p "test_*.py" -v
```

### Pruebas de Comportamiento (BDD):
```bash
behave tests/features/
```

---

## Estructura del Código

```text
├── assets/                  # Demostración en vídeo del sistema (demo.mp4)
├── docker-lab/              # Laboratorio Docker Compose con reglas iptables
├── frontend/                # Aplicación Web SPA React + Vite
└── src/
    └── tfm_scanner/
        ├── core/            # Núcleo de Dominio puro (independiente de frameworks)
        │   ├── models/      # Entidades: Host, Port, ScanResult
        │   ├── ports/       # Interfaces abstractas: ScannerPort, RepoPort, AIAdvisorPort
        │   └── services/    # Orquestador: NetworkScannerService
        └── adapters/        # Adaptadores de entrada y salida
            ├── input/       # CLI (Click) y BFF REST API (FastAPI)
            └── output/      # ScapyScanner, SocketScanner, SQLiteRepository, AIPentestAdvisor
```

---

## Licencia
Este proyecto está licenciado bajo los términos de la licencia MIT.
