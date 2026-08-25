#!/bin/bash

# Iniciar SSH
/usr/sbin/sshd

# Iniciar Nginx (Puerto 80)
service nginx start

# --- CONFIGURACIÓN DE FIREWALL (iptables) ---
# Limpiar cualquier regla anterior
iptables -F

# 1. Permitir tráfico local
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# 2. Permitir conexiones ya establecidas o relacionadas
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 3. Permitir SSH (Puerto 22) por completo
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# 4. REGLA DE FILTRADO SELECTIVO (Detección de Firewall con ACK Scan):
# Bloquear únicamente paquetes TCP con flag SYN (petición de conexión nueva) en puerto 80.
# Un escaneo SYN recibirá DROP (puerto filtrado), pero un escaneo ACK pasará el firewall
# y el host responderá con un RST (puerto no filtrado/abierto).
iptables -A INPUT -p tcp --dport 80 --syn -j DROP

# 5. Filtrar por completo el puerto 445 (DROP total) para simular puerto cerrado detrás de firewall duro
iptables -A INPUT -p tcp --dport 445 -j DROP

# Mantener el contenedor vivo
tail -f /dev/null
