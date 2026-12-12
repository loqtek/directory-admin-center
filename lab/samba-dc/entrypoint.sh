#!/bin/sh
# LAB ONLY. ROLE=provision (default) creates the domain; ROLE=join adds this container
# as an extra DC of an existing domain (JOIN_SERVER), so replication can be tested.
set -e
REALM="${REALM:-LAB.TEST}"
DOMAIN="${DOMAIN:-LAB}"
ROLE="${ROLE:-provision}"
[ "$ROLE" = "bare" ] || : "${ADMIN_PASSWORD:?set ADMIN_PASSWORD}"
DNSDOMAIN="$(echo "$REALM" | tr 'A-Z' 'a-z')"
BASEDN="DC=$(echo "$DNSDOMAIN" | sed 's/\./,DC=/g')"

# Each DC gets its own SSH host keys, kept on its data volume so they survive image rebuilds
# (the console pins them; identical or changing keys would look like an attack).
KEYS=/var/lib/samba/.ssh-hostkeys
if ls "$KEYS"/ssh_host_* >/dev/null 2>&1; then
  cp -p "$KEYS"/ssh_host_* /etc/ssh/
else
  ssh-keygen -A >/dev/null
  mkdir -p "$KEYS" && chmod 700 "$KEYS" && cp -p /etc/ssh/ssh_host_* "$KEYS"/
fi

command -v cron >/dev/null && cron   # runs the console's SYSVOL replication job, if set up

if [ "$ROLE" = "bare" ]; then
  # A plain server with Samba installed: the console's "Add a domain controller" joins it over SSH
  # and starts Samba itself (samba -D; no systemd in a container); "Remove" stops and cleans it.
  # The container stays up either way, like a real server would.
  echo "root:${SSH_ROOT_PASSWORD:?set SSH_ROOT_PASSWORD}" | chpasswd
  /usr/sbin/sshd
  if [ -f /var/lib/samba/private/sam.ldb ] && [ -f /etc/samba/smb.conf ]; then
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf 2>/dev/null || true
    echo "Joined earlier: starting Samba"; samba -D
  else
    echo "Bare server: waiting to be joined as a DC over SSH"
  fi
  exec sleep infinity
fi

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  if [ "$ROLE" = "join" ]; then
    : "${JOIN_SERVER:?set JOIN_SERVER}"
    echo "Waiting for ${JOIN_SERVER} ..."
    for i in $(seq 1 90); do
      if ldbsearch -H "ldap://${JOIN_SERVER}" -s base -b "" defaultNamingContext >/dev/null 2>&1; then break; fi
      sleep 2
    done
    # resolve AD names (SRV, _msdcs) through the existing DC while joining
    JOIN_IP="$(getent hosts "$JOIN_SERVER" | awk '{print $1; exit}')"
    printf 'search %s\nnameserver %s\n' "$DNSDOMAIN" "$JOIN_IP" > /etc/resolv.conf
    echo "Joining ${REALM} as an additional DC via ${JOIN_SERVER} (${JOIN_IP})"
    samba-tool domain join "$DNSDOMAIN" DC --server="$JOIN_SERVER" \
      -U"${DOMAIN}\\Administrator" --password="$ADMIN_PASSWORD" \
      --dns-backend=SAMBA_INTERNAL --option="dns forwarder = 127.0.0.11"
  else
    echo "Provisioning Samba AD domain ${REALM}"
    samba-tool domain provision --use-rfc2307 --realm="$REALM" --domain="$DOMAIN" \
      --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASSWORD" \
      --option="dns forwarder = 127.0.0.11"
    # seed a little demo data
    samba-tool ou create "OU=Staff,${BASEDN}" || true
    samba-tool ou create "OU=Disabled Users,${BASEDN}" || true
    samba-tool user create jdoe 'Welcome!2026x' --given-name=John --surname=Doe \
      --userou=OU=Staff --department=Sales --job-title="Account Manager" || true
    samba-tool group add "Sales" --group-scope=Global --group-type=Security || true
    samba-tool group addmembers "Sales" jdoe || true
  fi
fi
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf 2>/dev/null || true

# Use Samba's own DNS (it forwards everything else to Docker's resolver), so DRS
# replication can find partner DCs by their <guid>._msdcs names.
printf 'search %s\nnameserver 127.0.0.1\n' "$DNSDOMAIN" > /etc/resolv.conf

if [ -n "$SSH_ROOT_PASSWORD" ]; then
  echo "root:${SSH_ROOT_PASSWORD}" | chpasswd
  /usr/sbin/sshd
fi

exec samba --foreground --no-process-group --debug-stdout
