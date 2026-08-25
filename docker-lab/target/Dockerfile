FROM debian:bullseye-slim

# Instalar servicios básicos para simular máquina vulnerable
RUN apt-get update && apt-get install -y \
    nginx \
    openssh-server \
    vsftpd \
    netcat-openbsd \
    python3 \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Configurar SSH
RUN mkdir /var/run/sshd
RUN echo 'root:tfm_password123' | chpasswd
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config

# Configurar FTP
RUN echo "local_enable=YES" >> /etc/vsftpd.conf
RUN echo "anonymous_enable=YES" >> /etc/vsftpd.conf

# Copiar el script de inicio
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 21 22 80 445 8080

ENTRYPOINT ["/entrypoint.sh"]
