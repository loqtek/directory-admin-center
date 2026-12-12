"""Can this server store what a Samba AD DC needs on disk?

Samba keeps each SYSVOL file's Windows ACL in the `security.NTACL` extended attribute and mirrors it as a
POSIX ACL. Both must work under /var/lib/samba, or `samba-tool ntacl sysvolreset` fails with
"Your filesystem or build does not support posix ACLs" and Group Policy files get the wrong permissions.

Typical on Proxmox:
* unprivileged LXC containers can't set `security.*` attributes at all (needs a privileged container);
* container disks on ZFS have POSIX ACLs off unless the dataset has acltype=posixacl;
* ext4 container disks need the mount point option acl=1.

`check(remote)` tests this for real (writes a temp file and sets an ACL and attributes on it) and returns
the findings plus the exact commands to fix them.
"""
import re

SCRIPT = r'''
d=/var/lib/samba; [ -d "$d" ] || d=/var/lib
echo "dir=$d"
v=$(systemd-detect-virt 2>/dev/null); [ -z "$v" ] && { grep -qa 'container=lxc' /proc/1/environ 2>/dev/null && v=lxc || v=unknown; }
echo "virt=$v"
echo "uidmap=$(awk 'NR==1{print $1":"$2":"$3}' /proc/self/uid_map 2>/dev/null)"
echo "fstype=$(findmnt -no FSTYPE -T "$d" 2>/dev/null || stat -f -c %T "$d")"
echo "source=$(findmnt -no SOURCE -T "$d" 2>/dev/null)"
echo "options=$(findmnt -no OPTIONS -T "$d" 2>/dev/null)"
echo "hostname=$(hostname -s)"
python3 - "$d" <<'PYEOF'
import os, struct, sys, tempfile
d = sys.argv[1]
fd, p = tempfile.mkstemp(dir=d, prefix=".adac-fscheck-")
os.close(fd)
def t(name, fn):
    try:
        fn()
        print(name + "=ok")
    except OSError as e:
        print(name + "=fail:" + (e.strerror or str(e)))
# a real access ACL with a named user entry (USER_OBJ, USER nobody, GROUP_OBJ, MASK, OTHER)
acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, i) for tag, perm, i in
      [(1, 6, 0xFFFFFFFF), (2, 4, 65534), (4, 4, 0xFFFFFFFF), (16, 4, 0xFFFFFFFF), (32, 4, 0xFFFFFFFF)])
t("posix_acl", lambda: os.setxattr(p, "system.posix_acl_access", acl))
t("user_xattr", lambda: os.setxattr(p, "user.adac_test", b"1"))
t("security_xattr", lambda: os.setxattr(p, "security.adac_test", b"1"))
# Samba AD gives Windows groups Unix IDs from 3000000 up; unprivileged containers only map 0-65535
acl2 = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, i) for tag, perm, i in
      [(1, 6, 0xFFFFFFFF), (4, 4, 0xFFFFFFFF), (8, 4, 3000000), (16, 4, 0xFFFFFFFF), (32, 4, 0xFFFFFFFF)])
def ids():
    os.chown(p, -1, 3000000)
    os.setxattr(p, "system.posix_acl_access", acl2)
t("samba_ids", ids)
os.unlink(p)
PYEOF
'''


def check(r) -> dict:
    res = r.run(SCRIPT, timeout=60)
    f = {}
    for line in (res["stdout"] or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            f[k.strip()] = v.strip()
    if "posix_acl" not in f:
        return {"ok": None, "error": ((res["stderr"] or res["stdout"]).strip()[-300:] or "The check didn't run (is python3 installed?)"),
                "facts": f, "problems": [], "fix": None}
    virt = f.get("virt", "unknown")
    lxc = virt == "lxc"
    vm = virt not in ("lxc", "none", "unknown", "docker", "podman", "wsl")
    um = f.get("uidmap", "")
    privileged = None
    if um:
        parts = um.split(":")
        privileged = len(parts) == 3 and parts[0] == "0" and parts[1] == "0"
    fstype = (f.get("fstype") or "").lower()
    source = f.get("source") or ""
    m = re.search(r"(?:subvol|vm)-+(\d+)-+disk", source)  # rpool/data/subvol-105-disk-0, /dev/mapper/pve-vm--105--disk--0
    vmid = m.group(1) if m else ""
    ok_acl = f["posix_acl"] == "ok"
    ok_user = f.get("user_xattr") == "ok"
    ok_sec = f.get("security_xattr") == "ok"
    ok_ids = not ok_acl or f.get("samba_ids", "ok") == "ok"  # without ACLs it fails for that reason
    problems = []
    if not ok_ids:
        problems.append("Files can't belong to Samba's group IDs (3000000 and up)"
                        + (": an unprivileged container only has IDs 0-65535" if privileged is False else f" ({f['samba_ids'][5:]})"))
    if not ok_acl:
        problems.append(f"POSIX ACLs don't work on {f.get('dir')} ({fstype or 'unknown file system'}: {f['posix_acl'][5:]})")
    if not ok_user:
        problems.append(f"Extended attributes (user.*) don't work on {f.get('dir')}")
    if not ok_sec:
        problems.append("security.* extended attributes can't be set"
                        + (" (an unprivileged container can't: Samba stores Windows ACLs there)" if lxc and privileged is False else ""))
    out = {"ok": not problems, "facts": f, "virt": virt, "lxc": lxc, "vm": vm, "privileged": privileged,
           "fstype": fstype, "source": source, "vmid": vmid, "problems": problems,
           "summary": _summary(lxc, vm, privileged, fstype, not problems)}
    out["fix"] = None if not problems else _fix(lxc, vm, privileged, fstype, source, vmid, ok_acl, ok_sec and ok_ids, f.get("hostname", ""))
    return out


def _summary(lxc, vm, privileged, fstype, ok):
    where = ("a privileged LXC container" if lxc and privileged else "an unprivileged LXC container" if lxc
             else "a virtual machine" if vm else "this server")
    fs = f" on {fstype}" if fstype else ""
    if ok:
        return f"Samba can store its ACLs: {where}{fs}"
    return f"Samba can't store its ACLs: {where}{fs}"


def _fix(lxc, vm, privileged, fstype, source, vmid, ok_acl, ok_sec, hostname):
    ct = vmid or "<CTID>"
    steps = []
    if lxc:
        steps.append({"where": "Proxmox host", "title": "1. Shut the container down and back it up",
                      "commands": [f"pct shutdown {ct}", f"vzdump {ct} --mode stop --compress zstd --storage <backup-storage>"],
                      "note": "Shut it down first, and don't start it again until the restore is finished. Otherwise a DC could make "
                              "changes after the backup that the restore loses, which breaks replication (USN rollback). Never restore "
                              "an older backup over a DC. vzdump prints the archive's path."})
        n = 2
        if privileged is False or not ok_sec:
            steps.append({"where": "Proxmox host", "title": f"{n}. Restore it as a privileged container",
                          "commands": [f"pct restore {ct} <archive-from-step-1> --unprivileged 0 --force --storage <storage>"],
                          "note": "Samba stores Windows ACLs in security.* attributes, which only privileged containers can set. A privileged "
                                  "container's root is the host's root, so only do this for a server you trust. "
                                  "--force overwrites the existing container with the restored copy."})
            n += 1
        if not ok_acl or privileged is False:
            if fstype == "zfs":
                ds = source or f"<pool>/subvol-{ct}-disk-0"
                steps.append({"where": "Proxmox host", "title": f"{n}. Turn on POSIX ACLs for its ZFS disk",
                              "commands": [f"zfs set acltype=posixacl xattr=sa {ds}"],
                              "note": "Find the dataset with: zfs list | grep " + ct})
            else:
                steps.append({"where": "Proxmox host", "title": f"{n}. Turn on ACLs for its disk (mount option acl=1)",
                              "commands": [f"pct config {ct} | grep rootfs",
                                           f"pct set {ct} --rootfs <the rootfs value shown above>,acl=1"],
                              "note": "Keep the existing volume and size exactly as shown, and add ,acl=1. "
                                      "For a ZFS disk use zfs set acltype=posixacl xattr=sa <dataset> instead."})
            n += 1
        steps.append({"where": "Proxmox host", "title": f"{n}. Start it again",
                      "commands": [f"pct start {ct}"],
                      "note": None})
    elif vm:
        vid = vmid or "<VMID>"
        steps.append({"where": "Proxmox host", "title": "1. Snapshot or back up the VM first",
                      "commands": [f"qm snapshot {vid} before-samba-acl", f"# or: vzdump {vid} --mode snapshot --storage <backup-storage>"],
                      "note": None})
        if fstype == "zfs":
            steps.append({"where": f"Inside the VM ({hostname})", "title": "2. Turn on POSIX ACLs for the dataset",
                          "commands": [f"zfs set acltype=posixacl xattr=sa {source or '<dataset>'}"], "note": None})
        else:
            steps.append({"where": f"Inside the VM ({hostname})", "title": "2. Mount the file system with ACLs",
                          "commands": ["findmnt -no SOURCE,FSTYPE,OPTIONS -T /var/lib/samba",
                                       "# remove 'noacl' for that file system from /etc/fstab (ext4 has ACLs on by default), then:",
                                       "mount -o remount,acl /"],
                          "note": "XFS and Btrfs always support ACLs; ext4 does unless mounted with noacl."})
    else:
        steps.append({"where": "This server", "title": "Use a file system with POSIX ACLs and extended attributes",
                      "commands": ["findmnt -no SOURCE,FSTYPE,OPTIONS -T /var/lib/samba"],
                      "note": "ext4 (without noacl), XFS or Btrfs work; on ZFS set acltype=posixacl xattr=sa."})
    steps.append({"where": "This console", "title": "Then re-check and repair",
                  "commands": [],
                  "note": "New server: click Check again. Existing DC: Replication > SYSVOL replication > Run now, then Test on its row. "
                          "Also run Test replication in Replication > Status."})
    return {"kind": "lxc" if lxc else "vm" if vm else "other", "id": vmid, "steps": steps}
