"""Connection sensor for the target VM: one JSON line per inbound TCP connection attempt (lab NICs only).

Sniffs the wan and lan interfaces, pairs each inbound SYN with the target's own
reply, and records the outcome. This gives the port-scan signal without needing
a firewall log. SSH logins come separately from journald via Filebeat.
"""
import datetime, json, socket, struct, threading, time

OPEN = [80, 443, 5432, 8080]           # dummy services, so that some ports answer
LOG = "/var/log/lab-conn.json"


def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(256)
    while True:
        c, _ = s.accept()
        c.close()


for p in OPEN:
    threading.Thread(target=serve, args=(p,), daemon=True).start()

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
sock.settimeout(0.5)
pending, out = {}, open(LOG, "a", buffering=1)


def emit(key, started, iface, outcome):
    src, sport, dst, dport = key
    out.write(json.dumps({
        "@timestamp": datetime.datetime.fromtimestamp(started, datetime.timezone.utc).isoformat(),
        "event": {"dataset": "lab.conn", "outcome": outcome},
        "source": {"ip": src, "port": sport},
        "destination": {"ip": dst, "port": dport},
        "network": {"transport": "tcp"},
        "observer": {"ingress": {"interface": {"name": iface}}}}) + "\n")


last = time.time()
while True:
    try:
        pkt, addr = sock.recvfrom(256)
    except socket.timeout:
        pkt = None
    now = time.time()
    # addr: (ifname, proto, pkttype, ...); pkttype 4 == PACKET_OUTGOING
    if pkt and addr[0] in ("wan", "lan") and pkt[12:14] == b"\x08\x00" and pkt[23] == 6:
        ihl = (pkt[14] & 15) * 4
        tcp = 14 + ihl
        sport, dport = struct.unpack("!HH", pkt[tcp:tcp + 4])
        flags = pkt[tcp + 13]
        src, dst = socket.inet_ntoa(pkt[26:30]), socket.inet_ntoa(pkt[30:34])
        if addr[2] != 4:                       # inbound
            if flags & 0x12 == 0x02:           # SYN without ACK
                pending.setdefault((src, sport, dst, dport), (now, addr[0]))
        else:                                  # our reply decides the outcome
            k = (dst, dport, src, sport)
            if k in pending and flags & 0x12 == 0x12:   # SYN-ACK: port open
                emit(k, *pending.pop(k), "success")
            elif k in pending and flags & 0x04:         # RST: port closed
                emit(k, *pending.pop(k), "failure")
    if now - last > 1:
        last = now
        for k in [k for k, v in pending.items() if now - v[0] > 3]:
            emit(k, *pending.pop(k), "unknown")        # no reply: filtered/dropped
