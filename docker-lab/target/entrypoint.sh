#!/bin/bash

# Iniciar FTP
service vsftpd start

# Iniciar SSH
/usr/sbin/sshd

# Iniciar Nginx (Puerto 80)
service nginx start

# Simular puerto 8080 abierto con Python SimpleHTTPServer
cd /tmp
python3 -m http.server 8080 &

# Mantener el contenedor vivo
tail -f /dev/null
