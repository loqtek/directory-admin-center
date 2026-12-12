"""Decode the binary dnsRecord attribute of AD-integrated DNS zones (MS-DNSP 2.3.2.2)."""
import ipaddress
import struct

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 0: "ZERO"}


def _count_name(b: bytes, off: int) -> str:
    # DNS_COUNT_NAME: Length, LabelCount, then length-prefixed labels
    labels = []
    p = off + 2
    count = b[off + 1]
    for _ in range(count):
        ln = b[p]
        labels.append(b[p + 1:p + 1 + ln].decode("utf-8", "replace"))
        p += 1 + ln
    return ".".join(labels) + "."


def decode(raw: bytes) -> dict:
    data_len, rtype = struct.unpack_from("<HH", raw, 0)
    version, rank, flags, serial = struct.unpack_from("<BBHI", raw, 4)
    ttl = struct.unpack_from(">I", raw, 12)[0]
    timestamp = struct.unpack_from("<I", raw, 20)[0]
    data = raw[24:24 + data_len]
    t = TYPES.get(rtype, f"TYPE{rtype}")
    value = ""
    try:
        if rtype == 1:
            value = str(ipaddress.IPv4Address(data[:4]))
        elif rtype == 28:
            value = str(ipaddress.IPv6Address(data[:16]))
        elif rtype in (2, 5, 12):
            value = _count_name(data, 0)
        elif rtype == 15:
            pref = struct.unpack_from(">H", data, 0)[0]
            value = f"{pref} {_count_name(data, 2)}"
        elif rtype == 33:
            prio, weight, port = struct.unpack_from(">HHH", data, 0)
            value = f"{prio} {weight} {port} {_count_name(data, 6)}"
        elif rtype == 16:
            parts, p = [], 0
            while p < len(data):
                ln = data[p]
                parts.append(data[p + 1:p + 1 + ln].decode("utf-8", "replace"))
                p += 1 + ln
            value = " ".join('"%s"' % x for x in parts)
        elif rtype == 6:
            serial_no, refresh, retry, expire, minimum = struct.unpack_from(">IIIII", data, 0)
            primary = _count_name(data, 20)
            admin = _count_name(data, 20 + 2 + data[20])
            value = f"{primary} {admin} {serial_no} {refresh} {retry} {expire} {minimum}"
        elif rtype == 0:
            value = "(tombstone)"
        else:
            value = data.hex()
    except Exception:  # malformed record - show raw
        value = data.hex()
    return {"type": t, "type_id": rtype, "ttl": ttl, "serial": serial, "rank": rank,
            "static": timestamp == 0, "timestamp": timestamp, "value": value}
