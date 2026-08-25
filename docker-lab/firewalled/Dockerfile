FROM debian:bullseye-slim

# Instalar iptables y servicios para el contenedor detrás de firewall
RUN apt-get update && apt-get install -y \
    iptables \
    nginx \
    openssh-server \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Configurar SSH
RUN mkdir /var/run/sshd
RUN echo 'root:tfm_password123' | chpasswd
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config

# Copiar el script de inicio que monta las reglas del firewall
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# El contenedor necesita privilegios NET_ADMIN para que iptables funcione
ENTRYPOINT ["/entrypoint.sh"]
