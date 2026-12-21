"""The container image for a Samba domain controller in Docker, built on the Docker host from the text below.

A container made from it is an empty server: Samba is installed and SSH answers on the host's own address, with this
console's key only. The usual "Add a domain controller" or "Create a new domain" then turns it into a DC over SSH.
It uses the host's network, because clients and other DCs have to reach a DC on its real address and on many ports.
Samba only listens on that one address, so it stays out of the way of the host's own DNS stub and other networks.
"""
import base64
import re

IMAGE = "directory-admin-center/samba-dc:1"
PACKAGES = ("samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind krb5-user ldb-tools smbclient "
            "openssh-server procps iproute2 ca-certificates rsync cron bind9-dnsutils acl attr")

# start | stop | restart | disable: what systemctl is on an ordinary server
CONTROL = r"""#!/bin/sh
OFF=/var/lib/samba/.adac-off
stop() { pkill -x samba; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x samba >/dev/null || return 0; sleep 1; done; pkill -9 -x samba; sleep 1; }
start() { rm -f "$OFF"; pgrep -x samba >/dev/null || samba -D; sleep 3; pgrep -x samba >/dev/null; }
case "$1" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  disable) stop; touch "$OFF" ;;
  *) echo "usage: adac-samba start|stop|restart|disable" >&2; exit 2 ;;
esac
"""

ENTRYPOINT = r"""#!/bin/sh
set -e
[ -n "$ADAC_IP" ] && [ -n "$ADAC_SSH_KEY" ] || { echo "ADAC_IP and ADAC_SSH_KEY have to be set" >&2; exit 1; }
printf 'ip=%s\nforwarder=%s\n' "$ADAC_IP" "$ADAC_FORWARDER" > /etc/adac-container

# SSH: only root with the console's key, on this one address. Host keys live in the /etc volume.
mkdir -p /run/sshd /etc/ssh/adac
ssh-keygen -A >/dev/null
printf '%s\n' "$ADAC_SSH_KEY" > /etc/ssh/adac/authorized_keys
chmod 600 /etc/ssh/adac/authorized_keys
cat > /etc/ssh/sshd_config.d/adac.conf <<EOF
Port ${ADAC_SSH_PORT:-2222}
ListenAddress $ADAC_IP
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers root
# the second one: other DCs that copy SYSVOL from here (read-only, set up by the console)
AuthorizedKeysFile /etc/ssh/adac/authorized_keys .ssh/authorized_keys
EOF
/usr/sbin/sshd
cron

if [ -f /var/lib/samba/private/sam.ldb ] && [ -f /etc/samba/smb.conf ] && [ ! -e /var/lib/samba/.adac-off ]; then
  # a DC already: Docker gave this container the host's DNS settings again, but a DC asks itself
  realm=$(testparm -s --parameter-name=realm 2>/dev/null | tr 'A-Z' 'a-z')
  printf 'search %s\nnameserver 127.0.0.1\n' "$realm" > /etc/resolv.conf
  echo "Domain controller of $realm: starting Samba"
  /usr/sbin/adac-samba start
else
  echo "Ready to become a domain controller. Finish the setup in Directory Admin Center."
fi
echo "SSH host key: $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)"

# stop Samba properly when the container stops
trap '/usr/sbin/adac-samba stop; exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
"""


def _file(text: str, path: str) -> str:
    return f"echo {base64.b64encode(text.encode()).decode()} | base64 -d > {path} && chmod 755 {path}"


def dockerfile() -> str:
    """One text without other files, so it can be piped into docker build or put into a compose file."""
    return f"""FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {PACKAGES} \\
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* /etc/samba/smb.conf
RUN {_file(CONTROL, "/usr/sbin/adac-samba")}
RUN {_file(ENTRYPOINT, "/usr/sbin/adac-entrypoint")}
ENTRYPOINT ["/usr/sbin/adac-entrypoint"]
"""


# what has to survive when the container is replaced: the database, all settings, and the SYSVOL replication job
VOLUMES = [("data", "/var/lib/samba"), ("etc", "/etc"), ("local", "/usr/local/sbin"), ("root", "/root"), ("log", "/var/log/samba")]
CAPS = ["SYS_ADMIN"]     # Samba stores Windows permissions in security.* attributes, which only this may write
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$")


def container(name: str) -> str:
    return f"adac-dc-{name}"


def environment(ip: str, port: int, public_key: str, forwarder: str) -> dict:
    return {"ADAC_IP": ip, "ADAC_SSH_PORT": str(port), "ADAC_SSH_KEY": public_key, "ADAC_FORWARDER": forwarder}


def compose(name: str, ip: str, port: int, public_key: str, forwarder: str) -> str:
    """The same as a compose file. Every value was checked before, so none needs escaping."""
    text = "\n".join("        " + line for line in dockerfile().rstrip().splitlines())
    c = container(name)
    return f"""# A Samba domain controller in Docker, for a Linux host. Made by Directory Admin Center.
#   docker compose up -d --build
name: {c}

services:
  dc:
    container_name: {c}
    image: {IMAGE}
    build:
      context: .
      dockerfile_inline: |
{text}
    hostname: {name}
    network_mode: host        # clients and other DCs need its real address and many ports
    init: true
    restart: unless-stopped
    stop_grace_period: 30s
    cap_add: [{", ".join(CAPS)}]
    environment:
""" + "".join(f'      {k}: "{v}"\n' for k, v in environment(ip, port, public_key, forwarder).items()) + "    volumes:\n" + "".join(
        f"      - {v}:{p}\n" for v, p in VOLUMES) + "\nvolumes:\n" + "".join(f"  {v}:\n" for v, _ in VOLUMES)


def run_args(name: str, ip: str, port: int, public_key: str, forwarder: str) -> list:
    c = container(name)
    out = ["run", "-d", "--name", c, "--hostname", name, "--network", "host", "--init", "--restart", "unless-stopped", "--stop-timeout", "30"]
    for x in CAPS:
        out += ["--cap-add", x]
    for k, v in environment(ip, port, public_key, forwarder).items():
        out += ["-e", f"{k}={v}"]
    for v, p in VOLUMES:
        out += ["-v", f"{c}_{v}:{p}"]
    return out + [IMAGE]
