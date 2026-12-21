"""The limited root helper for Samba DCs (least privilege over SSH).

With "Limited helper" chosen for a DC, its SSH account is an ordinary user whose only sudo right is
``/usr/local/sbin/adac-helper``. Everything the console needs root for in day-to-day work is one of the fixed
actions below; the helper checks every argument itself. Root-only jobs (adding or removing DCs, setting up
SYSVOL replication, DC backups) still need a root or full-sudo account.

The same script also runs inline (``sh -c SCRIPT adac-helper ACTION ...``) for root and full-sudo accounts, so
there is one implementation of each privileged step whatever the account.
"""

HELPER_PATH = "/usr/local/sbin/adac-helper"
HELPER_VERSION = 1

# Keep in step with live.SIGNIN_LOG / live.SOURCES and sysvolrepl.STATE / CONF / PULL.
HELPER_SCRIPT = r'''#!/bin/sh
# adac-helper: the only command Directory Admin Center's SSH account may run as root on this DC.
# sudoers: <user> ALL=(root) NOPASSWD: /usr/local/sbin/adac-helper
# Each action is fixed and checks its own arguments. Run without arguments for the list.
set -u
VERSION=1
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
SIGNIN_LOG=/var/log/samba/adac-signins.log
SYSVOL_STATE=/var/lib/samba/adac-sysvol
SYSVOL_CONF=/etc/adac-sysvol-pull.conf
SYSVOL_PULL=/usr/local/sbin/adac-sysvol-pull

die() { echo "adac-helper: $*" >&2; exit 2; }

smbconf() {
  c=$(smbd -b 2>/dev/null | sed -n 's/^ *CONFIGFILE: *//p')
  echo "${c:-/etc/samba/smb.conf}"
}

# Files the console may replace. Anything else is refused.
config_ok() {
  case "$1" in
    "$(smbconf)"|/etc/krb5.conf|/etc/hosts|/etc/resolv.conf) return 0 ;;
  esac
  return 1
}

# smb.conf settings that run programs as root, give root file access or pull in other files. Adding or changing one
# would hand out root, so the helper refuses that; ones already in the file (Debian ships "panic action") may stay.
RISKY='^[[:space:]]*((root[[:space:]]*)?(preexec|postexec|exec)|((add|delete|rename)[[:space:]]+(user|group|machine|share|user[[:space:]]+to[[:space:]]+group)|change[[:space:]]+share|add[[:space:]]+port|add[[:space:]]+printer|delete[[:space:]]+printer|check[[:space:]]+password|set[[:space:]]+primary[[:space:]]+group|shutdown|abort[[:space:]]+shutdown|panic|message|dfree|get[[:space:]]+quota|set[[:space:]]+quota|print|lpq|lprm|lppause|lpresume|queuepause|queueresume|username[[:space:]]+map)[[:space:]]+(script|command|action)|passwd[[:space:]]+(program|chat)|magic[[:space:]]+script|include|config[[:space:]]+file|force[[:space:]]+(user|group)|admin[[:space:]]+users|root[[:space:]]+directory|private[[:space:]]+dir|lock[[:space:]]+directory|state[[:space:]]+directory|ntp[[:space:]]+signd[[:space:]]+socket[[:space:]]+directory)[[:space:]]*='

risky_lines() { grep -Ei "$RISKY" "$1" 2>/dev/null | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//' | tr 'A-Z' 'a-z' | sort -u; }

# smbconf_safe NEW CURRENT: refuse risky settings in NEW that CURRENT doesn't already have
smbconf_safe() {
  a=$(mktemp) && b=$(mktemp) || exit 1
  risky_lines "$1" > "$a"; risky_lines "$2" > "$b"
  added=$(comm -23 "$a" "$b"); rm -f "$a" "$b"
  if [ -n "$added" ]; then
    die "refused: these smb.conf settings run programs as root or change where Samba keeps its files, so only root may add them: $(echo "$added" | tr '\n' ';')"
  fi
}

is_stamp() { case "$1" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) return 0 ;; esac; return 1; }

systemd_samba() { [ -d /run/systemd/system ] && systemctl cat samba-ad-dc >/dev/null 2>&1; }

# a container made by the console has its own way to start and stop Samba
container_samba() { [ -x /usr/sbin/adac-samba ]; }

tls_path() {
  p=$(testparm -s --parameter-name="private dir" 2>/dev/null); [ -n "$p" ] || p=/var/lib/samba/private
  v=$(testparm -s --parameter-name="tls $1" 2>/dev/null)
  case "$v" in
    /*) ;;
    "") case "$1" in keyfile) v="$p/tls/key.pem" ;; certfile) v="$p/tls/cert.pem" ;; cafile) v="$p/tls/ca.pem" ;; esac ;;
    *) v="$p/$v" ;;
  esac
  echo "$v"
}

action=${1:-}
[ $# -gt 0 ] && shift
case "$action" in
  version)
    echo "$VERSION" ;;

  write-config)          # write-config PATH  < new content
    [ $# -eq 1 ] || die "usage: write-config PATH"
    config_ok "$1" || die "not a file the console may change: $1"
    t=$(mktemp) || exit 1
    cat > "$t" || { rm -f "$t"; exit 1; }
    if [ "$1" = "$(smbconf)" ]; then (smbconf_safe "$t" "$1") || { rm -f "$t"; exit 2; }; fi
    [ -f "$1" ] && cp -p "$1" "$1.bak.$(date +%Y%m%d%H%M%S)"
    cat "$t" > "$1"; rc=$?; rm -f "$t"; exit $rc ;;

  restore-config)        # restore-config PATH BACKUP
    [ $# -eq 2 ] || die "usage: restore-config PATH BACKUP"
    config_ok "$1" || die "not a file the console may change: $1"
    case "$2" in "$1".bak.*) is_stamp "${2#"$1".bak.}" || die "not a backup of $1" ;; *) die "not a backup of $1" ;; esac
    [ -f "$2" ] || die "no such backup: $2"
    if [ "$1" = "$(smbconf)" ]; then smbconf_safe "$2" "$1"; fi
    [ -f "$1" ] && cp -p "$1" "$1.bak.$(date +%Y%m%d%H%M%S)"
    cat "$2" > "$1" ;;

  reload)
    exec smbcontrol all reload-config ;;

  service)               # service NAME start|stop|restart|reload
    [ $# -eq 2 ] || die "usage: service NAME ACTION"
    case "$1" in samba-ad-dc|samba|smbd|nmbd|winbind|bind9|named|chrony|chronyd|ntp|ntpsec) ;; *) die "not a service the console manages: $1" ;; esac
    case "$2" in start|stop|restart|reload) ;; *) die "unknown service action: $2" ;; esac
    if container_samba; then
      [ "$1" = samba-ad-dc ] && [ "$2" != reload ] || die "only samba-ad-dc can be started and stopped in this container"
      exec /usr/sbin/adac-samba "$2"
    fi
    exec systemctl "$2" "$1" ;;

  restart-samba)         # restart and wait until it runs again; exit 3 when Samba isn't run by systemd
    container_samba && exec /usr/sbin/adac-samba restart
    systemd_samba || { echo "not-systemd"; exit 3; }
    systemctl restart samba-ad-dc && sleep 3 && systemctl is-active --quiet samba-ad-dc ;;

  sysvolreset)
    exec samba-tool ntacl sysvolreset ;;

  sysvolcheck)
    exec samba-tool ntacl sysvolcheck ;;

  signin-log)            # prepare the sign-in log file and its rotation
    mkdir -p /var/log/samba && touch "$SIGNIN_LOG" && chmod 640 "$SIGNIN_LOG" || exit 1
    chgrp adm "$SIGNIN_LOG" 2>/dev/null
    if [ -d /etc/logrotate.d ]; then
      printf '%s {\n    size 20M\n    rotate 5\n    missingok\n    notifempty\n    compress\n    copytruncate\n}\n' "$SIGNIN_LOG" > /etc/logrotate.d/adac-signins
    fi ;;

  tail)                  # tail SOURCE: follow one of the DC logs the console shows
    case "${1:-}" in
      signins) exec tail -n 300 -F "$SIGNIN_LOG" ;;
      samba)
        f=$(ls /var/log/samba/log.samba /var/log/samba/log.smbd 2>/dev/null)
        if [ -n "$f" ]; then exec tail -n 150 -F $f; else exec journalctl -u samba-ad-dc -n 200 -f --no-pager -o short-iso; fi ;;
      service) exec journalctl -u samba-ad-dc -u samba -n 200 -f --no-pager -o short-iso ;;
      system) exec journalctl -p warning -n 200 -f --no-pager -o short-iso ;;
      sysvol) exec tail -n 100 -F "$SYSVOL_STATE/last.log" ;;
      ssh) exec journalctl -t sshd -n 100 -f --no-pager -o short-iso ;;
      *) die "unknown log: ${1:-}" ;;
    esac ;;

  tls-paths)             # where Samba keeps its LDAPS key and certificates
    for n in keyfile certfile cafile; do echo "$n=$(tls_path $n)"; done
    echo "systemd=$({ systemd_samba || container_samba; } && echo 1)" ;;

  tls-install)           # tls-install keyfile|certfile|cafile STAMP  < base64 PEM
    [ $# -eq 2 ] || die "usage: tls-install KIND STAMP"
    case "$1" in keyfile|certfile|cafile) ;; *) die "unknown TLS file: $1" ;; esac
    is_stamp "$2" || die "bad stamp"
    q=$(tls_path "$1"); umask 077
    mkdir -p "$(dirname "$q")" || exit 1
    [ -f "$q" ] && cp -p "$q" "$q.adac-$2"
    mode=644; [ "$1" = keyfile ] && mode=600
    base64 -d > "$q.new" && chmod "$mode" "$q.new" && mv -f "$q.new" "$q" ;;

  tls-rollback)          # tls-rollback STAMP KIND...: put the files from before STAMP back (or remove ones that were new)
    [ $# -ge 2 ] || die "usage: tls-rollback STAMP KIND..."
    s=$1; shift; is_stamp "$s" || die "bad stamp"
    for n in "$@"; do
      case "$n" in keyfile|certfile|cafile) ;; *) die "unknown TLS file: $n" ;; esac
      q=$(tls_path "$n")
      if [ -f "$q.adac-$s" ]; then mv -f "$q.adac-$s" "$q"; else rm -f "$q"; fi
    done ;;

  sysvol-status)         # the SYSVOL pull job's settings, last result and log (sections separated by @@)
    cat "$SYSVOL_CONF" 2>/dev/null; echo '@@'
    cat "$SYSVOL_STATE/status" 2>/dev/null; echo '@@'
    cat "$SYSVOL_STATE/last_ok" 2>/dev/null; echo '@@'
    tail -n 25 "$SYSVOL_STATE/last.log" 2>/dev/null; echo '@@'
    if [ -f /etc/systemd/system/adac-sysvol-pull.timer ]; then echo systemd; elif [ -f /etc/cron.d/adac-sysvol-pull ]; then echo cron; fi; echo '@@'
    date -u +%s; echo '@@'
    [ -n "${1:-}" ] && grep -qF -- "$1" "$SYSVOL_PULL" 2>/dev/null && echo current
    [ -e "$SYSVOL_STATE/need_reset" ] && echo need_reset
    true ;;

  sysvol-pull)           # run the SYSVOL pull job now
    [ -x "$SYSVOL_PULL" ] || die "SYSVOL replication isn't set up on this DC"
    LOCK_WAIT=300 exec "$SYSVOL_PULL" ;;

  "")
    echo "adac-helper $VERSION: version write-config restore-config reload service restart-samba sysvolreset sysvolcheck signin-log tail tls-paths tls-install tls-rollback sysvol-status sysvol-pull" ;;

  *)
    die "unknown action: $action (this helper is version $VERSION; the console may need a newer one)" ;;
esac
'''


def setup_script(user: str = "adac") -> str:
    """A script to run once as root on a Samba DC: creates the limited account, installs the helper and its sudo rule."""
    return f'''#!/bin/sh
# Directory Admin Center: limited SSH account for this Samba DC.
# Run as root on the DC. Safe to run again: it updates the helper and leaves the account as it is.
set -e
U={user}    # the SSH user the console signs in as

getent passwd "$U" >/dev/null || useradd --create-home --shell /bin/sh "$U"

cat > {HELPER_PATH}.new <<'ADAC_HELPER_END'
{HELPER_SCRIPT.rstrip()}
ADAC_HELPER_END
chown root:root {HELPER_PATH}.new && chmod 0755 {HELPER_PATH}.new && mv -f {HELPER_PATH}.new {HELPER_PATH}

echo "$U ALL=(root) NOPASSWD: {HELPER_PATH}" > /etc/sudoers.d/adac-helper.new
chmod 0440 /etc/sudoers.d/adac-helper.new
visudo -cf /etc/sudoers.d/adac-helper.new && mv -f /etc/sudoers.d/adac-helper.new /etc/sudoers.d/adac-helper

echo "Done. Next:"
echo " 1. Give $U a way to sign in: an SSH key in ~$U/.ssh/authorized_keys (recommended), or a password (passwd $U)."
echo " 2. In the console: Settings > Domain controllers > this DC > SSH user $U, root access 'Limited helper', then Test SSH."
'''
