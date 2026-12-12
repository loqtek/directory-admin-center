# LAB ONLY: a disposable Samba AD domain controller with SSH for testing the web UI.
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind \
      krb5-user ldb-tools smbclient openssh-server sudo procps iproute2 ca-certificates rsync cron bind9-dnsutils \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd && rm -f /etc/ssh/ssh_host_* \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh
EXPOSE 22 53 88 389 445 636
ENTRYPOINT ["/entrypoint.sh"]
