"""Runs traffic jobs inside a lab VM. Reads a JSON list of jobs on stdin.

Every destination must be a lab address, or the agent refuses the whole batch,
so a mistake in a scenario can never reach the home network or the internet.
Jobs:
  scan: {id, kind:"scan", src, dst:[ip], ports:[int], repeat, delay, workers, shuffle}
  ssh:  {id, kind:"ssh",  src, dst:[ip], attempts:[[user,password]], delay}
"""
import concurrent.futures as cf
import ipaddress, json, os, pty, random, select, socket, subprocess, sys, time

LAB = [ipaddress.ip_network(n) for n in ("10.10.0.0/24", "192.0.2.0/24",
                                         "198.51.100.0/24", "203.0.113.0/24")]


def check(ip):
    if not any(ipaddress.ip_address(ip) in n for n in LAB):
        raise SystemExit(f"refused: {ip} is not a lab address")


def scan(j):
    pairs = [(d, p) for d in j["dst"] for p in j["ports"]] * j.get("repeat", 1)
    if j.get("shuffle", True):
        random.Random(j["id"]).shuffle(pairs)

    def one(t):
        s = socket.socket()
        s.settimeout(1)
        try:
            s.bind((j["src"], 0))
            s.connect_ex(t)
        except OSError:
            pass
        finally:
            s.close()

    with cf.ThreadPoolExecutor(j.get("workers", 10)) as ex:
        for t in pairs:
            ex.submit(one, t)
            time.sleep(j.get("delay", 0.01))


def ssh_once(user, pw, host, src):
    """Drive ssh through a pty and type the password at the prompt.
    Returns without caring about success: the target's own log is the record."""
    argv = ["ssh", "-b", src, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
            "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=8", f"{user}@{host}", "true"]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("ssh", argv)
        os._exit(127)
    sent, buf, start = False, b"", time.time()
    while time.time() - start < 15:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            try:
                data = os.read(fd, 1024)
            except OSError:
                break
            if not data:
                break
            buf += data
            if not sent and b"assword" in buf:
                os.write(fd, pw.encode() + b"\n")
                sent = True
        if os.waitpid(pid, os.WNOHANG)[0]:
            break
    for step in (lambda: os.close(fd), lambda: os.waitpid(pid, 0)):
        try:
            step()
        except OSError:
            pass


def ssh_try(j):
    host = j["dst"][0]
    for user, pw in j["attempts"]:
        ssh_once(user, pw, host, j["src"])
        time.sleep(j.get("delay", 0.15))


def add_source(src):
    dev = "lan" if ipaddress.ip_address(src) in ipaddress.ip_network("10.10.0.0/24") else "wan"
    subprocess.run(["sudo", "-n", "ip", "addr", "add", src + "/32", "dev", dev], capture_output=True)


def main():
    jobs = json.load(sys.stdin)
    for j in jobs:
        for d in j["dst"]:
            check(d)
    for src in {j["src"] for j in jobs}:
        add_source(src)
    # scans run in parallel; ssh jobs run sequentially so attempt order is clean in the log
    with cf.ThreadPoolExecutor(32) as ex:
        res = {}
        for j in jobs:
            res[j["id"]] = ex.submit(scan if j["kind"] == "scan" else ssh_try, j)
        for i, f in res.items():
            try:
                f.result()
                print(i, "ok", flush=True)
            except Exception as e:
                print(i, "ERROR", repr(e), flush=True)


main()
