#!/usr/bin/env python3
"""Capture a noli-mesh helper's network traffic and report Tailscale log uploads.

Re-run on every Tailscale bump (Mesh Core #8). `run` drives a helper with
throwaway state through login request, idle, disconnect/reconnect and logout
while capturing packets; `analyze` reads the capture and reports TLS
ClientHello SNI, DNS and connections for log.tailscale.com. `selftest` proves
the capture and analyzer see IPv4 and IPv6 ClientHellos on any port.

The scenario never completes a Tailscale sign-in: it only requests the auth
URL. It therefore exercises tsnet start, the logger and control registration
traffic, not enrolled-node behaviour.

    log_upload_capture.py selftest [--interface lo0]
    log_upload_capture.py run --helper PATH --out DIR [--idle 60] [--interface IF ...]
                              [--seed-log-buffer] [--log-sink ADDR:PORT]
    log_upload_capture.py analyze --out DIR --expect {uploads,none}

--seed-log-buffer starts from a non-empty logtail buffer, as left by a release
that uploaded logs; a fixed build must discard it without uploading.
--log-sink accepts and drains TCP connections on ADDR:PORT (e.g. [::1]:443)
for runs where log.tailscale.com is redirected to a local address, such as an
IPv6 positive control in a container with --add-host log.tailscale.com:::1.

macOS captures with tshark on the listed interfaces (libpcap has no `any`),
keeping DNS plus TCP sent from those interfaces' addresses because BPF buffers
are capped at 512 KiB, and attributes flows to the helper by polling lsof.
Linux captures all TCP and DNS with `tcpdump -i any`; run it in a dedicated
network namespace (e.g. a container) so every flow belongs to the helper.
The helper starts only after the capture file holds a readiness probe (a DNS
query for nm-capture-ready-*.invalid); tshark is required on both OSes. Any
reported packet drop makes an absence verdict inconclusive.
"""
import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LOG_HOST = "log.tailscale.com"
# All TCP of both address families, plus DNS. libpcap's tcp[...] offsets only
# apply to IPv4, so no TCP-header arithmetic: a narrower filter silently drops
# IPv6 handshakes. Any port is kept so a proxied upload is still seen. A 4 KiB
# snapshot length keeps whole ClientHellos (Go's are about 2 KiB, even before
# TSO segmentation) while bounding the copy of bulk packets.
SNAPLEN = "4096"
CAPTURE_FILTER = "tcp or port 53"


def local_addresses(interface):
    out = subprocess.run(["ifconfig", interface], capture_output=True, text=True, check=True).stdout
    return [m.split("%")[0] for m in re.findall(r"^\s+inet6? (\S+)", out, re.M)]


# Outbound TCP segments that carry payload or SYN/FIN/RST, written separately
# for each address family (libpcap's tcp[] offsets are IPv4-only; for IPv6 the
# TCP header follows the fixed 40-byte header). IPv6 TCP behind extension
# headers is kept whole.
OUTBOUND_TCP = (
    "(ip and tcp and (tcp[tcpflags] & (tcp-syn|tcp-fin|tcp-rst) != 0"
    " or ip[2:2] - ((ip[0] & 0x0f) << 2) - ((tcp[12] & 0xf0) >> 2) > 0))"
    " or (ip6 and ip6[6] = 6 and (ip6[53] & 0x07 != 0 or ip6[4:2] - ((ip6[52] & 0xf0) >> 2) > 0))"
    " or (ip6 and tcp and ip6[6] != 6)")


def outbound_filter(interfaces):
    """DNS plus TCP sent from this host's addresses on the captured interfaces.

    macOS caps BPF buffers at debug.bpf_maxbufsize (512 KiB), so a busy host's
    downloads (and the pure ACKs they trigger) overflow an all-TCP capture.
    Uploads, SYNs, every ClientHello segment and proxy CONNECTs are outbound
    segments with payload or SYN, so this keeps every packet the verdict needs
    for both IPv4 and IPv6."""
    addresses = sorted({a for i in interfaces for a in local_addresses(i)})
    if not addresses:
        raise SystemExit("no addresses on the capture interfaces")
    return "port 53 or ((" + " or ".join("src host " + a for a in addresses) + ") and (" + OUTBOUND_TCP + "))"


def capture_command(pcap, interfaces):
    if sys.platform == "darwin":
        if not interfaces:
            raise SystemExit("macOS needs --interface for each active interface")
        return ["tshark", "-q", "-s", SNAPLEN, "-f", outbound_filter(interfaces), "-w", str(pcap)] + [x for i in interfaces for x in ("-i", i)]
    # A dedicated namespace carries only the helper's traffic: keep all TCP.
    return ["tcpdump", "-i", "any", "-s", SNAPLEN, "-B", "262144", "-U", "-w", str(pcap), CAPTURE_FILTER]


PROBE_PREFIX = "nm-capture-ready-"


def probe_target(interfaces):
    """An address whose port-53 traffic crosses a captured interface."""
    if sys.platform != "darwin":
        return "127.0.0.1"  # tcpdump -i any includes loopback
    route = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True).stdout
    fields = dict(re.findall(r"^\s*(\w+): (\S+)", route, re.M))
    if fields.get("interface") in interfaces and "gateway" in fields:
        return fields["gateway"]
    if "lo0" in interfaces:
        return "127.0.0.1"
    raise SystemExit("no capture-readiness probe target: capture the default-route interface or lo0")


def send_probe(target, name):
    """A DNS query for a unique .invalid name; the capture filters keep port 53."""
    query = b"\x4e\x4d\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(query, (target, 53))


def captured_probes(pcap):
    """Probe indices already written to the (still growing) capture file."""
    out = subprocess.run(["tshark", "-r", str(pcap), "-Y", f'dns.qry.name contains "{PROBE_PREFIX}"',
                          "-T", "fields", "-e", "dns.qry.name"], capture_output=True, text=True).stdout
    return {int(m) for m in re.findall(PROBE_PREFIX + r"\d+-(\d+)\.invalid", out)}


def wait_until_captured(send, captured, timeout=60, interval=0.2):
    """Send numbered probes until one appears in the capture.

    tshark prints "Capturing on" before its dumpcap child has opened every
    interface, so the banner does not prove packets are being recorded.
    Returns (probes sent, index of the first probe captured)."""
    deadline, sent = time.monotonic() + timeout, 0
    while time.monotonic() < deadline:
        send(sent)
        sent += 1
        time.sleep(interval)
        seen = captured()
        if seen:
            return sent, min(seen)
    raise SystemExit(f"capture never recorded any of {sent} readiness probes")


class Capture:
    """A running capture; returns only once it has recorded a readiness probe."""

    def __init__(self, command, pcap, target):
        self.process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        self.lines = []

        def collect():
            for line in self.process.stderr:
                self.lines.append(line)

        self.reader = threading.Thread(target=collect, daemon=True)
        self.reader.start()
        nonce = f"{os.getpid()}"
        self.probes_sent, self.first_probe_seen = wait_until_captured(
            lambda n: send_probe(target, f"{PROBE_PREFIX}{nonce}-{n}.invalid"),
            self._captured(pcap))

    def _captured(self, pcap):
        def check():
            if self.process.poll() is not None:
                raise SystemExit("capture exited: " + "".join(self.lines))
            return captured_probes(pcap) if pcap.exists() else set()
        return check

    def stop(self):
        time.sleep(3)
        self.process.terminate()
        self.process.wait(timeout=30)
        self.reader.join(timeout=30)
        return "".join(self.lines)


def capture_drops(stderr):
    """Total packets the capture tool reports as dropped, for every interface.

    tshark prints "1 packet dropped from en0" / "N packets dropped from en0";
    tcpdump prints "N packets dropped by kernel" (and "by interface")."""
    return sum(int(n) for n in re.findall(r"(\d+) packets? dropped", stderr))


def control(sock, op, timeout=30):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(str(sock))
        conn.sendall(json.dumps({"op": op}).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


def tailscale_files(state):
    root = state / "tailscale"
    if not root.is_dir():
        return {}
    return {str(p.relative_to(root)): p.stat().st_size for p in sorted(root.rglob("*")) if p.is_file()}


def watch_sockets(pid, flows, remotes, stop):
    # lsof only sees the helper's open sockets; a 100ms poll still sees logtail's
    # keep-alive connection. Unattributed log uploads are reported separately.
    # Remote endpoints are evidence independent of capture drops.
    while not stop.is_set():
        out = subprocess.run(["lsof", "-a", "-n", "-P", "-p", str(pid), "-i"], capture_output=True, text=True).stdout
        for line in out.splitlines()[1:]:
            name = line.split()[-2] if line.endswith(")") else line.split()[-1]
            if "->" in name:
                local, remote = name.split("->", 1)
                flows.add(local.rsplit(":", 1)[1])
                remotes.add(remote)
        stop.wait(0.1)


def log_host_addresses():
    try:
        return {info[4][0] for info in socket.getaddrinfo(LOG_HOST, 443, proto=socket.IPPROTO_TCP)}
    except OSError:
        return set()


def parse_address(value):
    host, _, port = value.rpartition(":")
    return host.strip("[]"), int(port)


class Sink:
    """Accept and drain TCP connections, standing in for a redirected log host."""

    def __init__(self, host, port):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.listener = socket.socket(family, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((host, port))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.accepted = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self._drain, args=(conn,), daemon=True).start()

    @staticmethod
    def _drain(conn):
        with conn:
            conn.settimeout(10)
            try:
                while conn.recv(65536):
                    pass
            except OSError:
                pass

    def close(self):
        self.listener.close()


def run(args):
    out = Path(args.out)
    out.mkdir(mode=0o700, parents=True)
    work = Path(tempfile.mkdtemp(prefix="nm-cap-", dir="/tmp"))
    state, runtime = work / "state", work / "run"
    runtime.mkdir(mode=0o700)
    pcap = out / "capture.pcapng"
    capture = capture_command(pcap, args.interface)
    sink = Sink(*parse_address(args.log_sink)) if args.log_sink else None
    capturer = Capture(capture, pcap, probe_target(args.interface))
    timeline = []

    def mark(event, **extra):
        timeline.append({"t": round(time.time(), 3), "event": event, **extra})
        print(f"[{time.strftime('%H:%M:%S')}] {event} {json.dumps(extra) if extra else ''}", flush=True)

    if args.seed_log_buffer:
        # Upgrade case: a non-empty logtail buffer left by an uploading release.
        (state / "tailscale").mkdir(mode=0o700, parents=True)
        state.chmod(0o700)
        lines = "".join(json.dumps({"text": f"stale line {i} buffered by an earlier release"}) + "\n" for i in range(20))
        (state / "tailscale" / "tailscaled.log1.txt").write_text(lines)
        mark("seeded stale log buffer", files=tailscale_files(state))
    env = {k: v for k, v in os.environ.items() if not k.startswith("TS_") and not k.startswith("TSNET_")}
    sock = runtime / "control.sock"
    # Own session: a helper child stuck between fork and exec is killed with it.
    helper = subprocess.Popen([args.helper, "serve", "--state-dir", str(state), "--control", str(sock),
                               "--ingress", str(runtime / "ingress.sock"), "--name", "log-capture", "--owner-stdin"],
                              stdin=subprocess.PIPE, env=env, start_new_session=True)
    flows, remotes, stop = set(), set(), threading.Event()
    watcher = None
    if shutil.which("lsof") and sys.platform == "darwin":
        watcher = threading.Thread(target=watch_sockets, args=(helper.pid, flows, remotes, stop), daemon=True)
        watcher.start()
    mark("helper started", pid=helper.pid, version=subprocess.run([args.helper, "--version"], capture_output=True, text=True).stdout.strip())
    completed = False
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)

        def login(label):
            mark(label, reply=control(sock, "login").get("ok"))
            for _ in range(120):
                status = control(sock, "status")["value"]
                if status["state"] != "starting":
                    break
                time.sleep(0.5)
            mark("status", state=status["state"], auth_url=bool(status["auth_url"]), error=status["error"])

        login("login requested")
        mark("tailscale files after start", files=tailscale_files(state))
        time.sleep(args.idle)
        mark("idle complete", state=control(sock, "status")["value"]["state"])
        mark("disconnect", reply=control(sock, "disconnect").get("ok"))
        time.sleep(5)
        login("reconnect requested")
        time.sleep(15)
        mark("tailscale files before logout", files=tailscale_files(state))
        mark("logout", reply=control(sock, "logout", timeout=120).get("ok"))
        time.sleep(5)
        completed = True
    except (OSError, ValueError, KeyError) as error:
        mark("scenario step failed", error=repr(error))
    finally:
        helper.stdin.close()
        try:
            helper.wait(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(helper.pid, 9)
            helper.wait()
            completed = False
            mark("helper killed after owner-stdin shutdown timed out")
        stop.set()
        if watcher:
            watcher.join()
        mark("helper exited", code=helper.returncode)
        err = capturer.stop()
        if sink:
            mark("log sink", address=args.log_sink, accepted=sink.accepted)
            sink.close()
        shutil.rmtree(work, ignore_errors=True)
    (out / "scenario.json").write_text(json.dumps({
        "helper": args.helper, "platform": sys.platform, "capture": capture, "completed": completed,
        "readiness_probes": {"sent": capturer.probes_sent, "first_captured": capturer.first_probe_seen},
        "attribution": "lsof" if watcher else "namespace", "helper_ports": sorted(flows),
        "helper_remote_endpoints": sorted(remotes),
        "proxy_environment": sorted(k for k in env if k.lower().endswith("_proxy")),
        "timeline": timeline, "capture_stderr": err[-4000:]}, indent=1))


def tshark(pcap, display, fields):
    cmd = ["tshark", "-r", str(pcap), "--enable-heuristic", "tls_tcp", "-Y", display, "-T", "fields", "-E", "separator=\t"]
    for field in fields:
        cmd += ["-e", field]
    return [line.split("\t") for line in subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines()]


def client_hello_sni(payload):
    """Return the SNI from the start of a TLS ClientHello record, or "".

    A backstop for hellos tshark does not dissect; SNI usually precedes Go's
    large post-quantum key share, so the first segment normally holds it."""
    b, i = bytes.fromhex(payload.replace(":", "")), 43  # record(5)+handshake(4)+version(2)+random(32)
    try:
        if b[0] != 0x16 or b[5] != 0x01:
            return ""
        i += 1 + b[i]  # session ID
        i += 2 + int.from_bytes(b[i:i + 2], "big")  # cipher suites
        i += 1 + b[i]  # compression methods
        i += 2  # extensions length
        while i + 4 <= len(b):
            kind, size = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
            if kind == 0:  # server_name: list length, name type, name length, name
                return b[i + 9:i + 9 + int.from_bytes(b[i + 7:i + 9], "big")].decode("ascii", "replace")
            i += 4 + size
    except IndexError:
        pass
    return ""


def analyze_capture(pcap, stderr, ports, isolated):
    # One ClientHello per TCP stream: tshark's reassembled SNI, else the
    # first-segment parse.
    streams = {}
    for stream, dst4, dst6, sport, name in tshark(pcap, "tls.handshake.type == 1", ["tcp.stream", "ip.dst", "ipv6.dst", "tcp.srcport", "tls.handshake.extensions_server_name"]):
        streams[stream] = (dst4 or dst6, sport, name)
    for stream, dst4, dst6, sport, payload in tshark(pcap, "tcp.len > 5 && tcp.payload[0] == 0x16 && tcp.payload[5] == 0x01", ["tcp.stream", "ip.dst", "ipv6.dst", "tcp.srcport", "tcp.payload"]):
        if not streams.get(stream, ("", "", ""))[2]:
            streams[stream] = (dst4 or dst6, sport, client_hello_sni(payload))
    sni, helper_sni, log_hellos = {}, {}, []
    for dst, sport, name in streams.values():
        name = name or "(none)"
        sni[name] = sni.get(name, 0) + 1
        mine = isolated or sport in ports
        if mine:
            helper_sni[name] = helper_sni.get(name, 0) + 1
        if name == LOG_HOST:
            log_hellos.append({"dst": dst, "srcport": sport, "helper": mine})
    # Catches the name anywhere else in the helper's TCP, e.g. a proxy CONNECT or
    # an unparsed hello. Unattributed matches on a shared host are often other
    # software carrying the text (e.g. a local editor or agent), so only count them.
    raw = tshark(pcap, f'tcp contains "{LOG_HOST}"', ["tcp.srcport", "tcp.dstport"])
    helper_raw = [r for r in raw if isolated or r[0] in ports or r[1] in ports]
    dns = tshark(pcap, f'dns.qry.name == "{LOG_HOST}"', ["dns.flags.response", "dns.a", "dns.aaaa"])
    answers = {a for row in dns if row[0] in ("1", "True") for col in row[1:] for a in col.split(",") if a}
    syns = tshark(pcap, "tcp.flags.syn == 1 && tcp.flags.ack == 0", ["ip.dst", "ipv6.dst", "tcp.srcport"])
    to_log_ips = [{"dst": d4 or d6, "srcport": p, "helper": isolated or p in ports} for d4, d6, p in syns if (d4 or d6) in answers]
    total = int(subprocess.run(["capinfos", "-c", "-M", "-T", str(pcap)], capture_output=True, text=True).stdout.splitlines()[-1].split("\t")[-1])
    families = {"ipv4": len(tshark(pcap, "ip && tcp", ["frame.number"])), "ipv6": len(tshark(pcap, "ipv6 && tcp", ["frame.number"]))}
    return {
        "packets": total, "tcp_packets_by_family": families, "dropped": capture_drops(stderr),
        "client_hello_sni_all": sni, "client_hello_sni_helper": helper_sni,
        "log_host_client_hellos": log_hellos, "segments_containing_log_host": len(raw),
        "helper_segments_containing_log_host": len(helper_raw),
        "log_host_dns_queries": sum(1 for row in dns if row[0] not in ("1", "True")),
        "log_host_dns_answers": sorted(answers), "tcp_connects_to_log_host_answers": to_log_ips,
    }


def analyze(args):
    out = Path(args.out)
    scenario = json.loads((out / "scenario.json").read_text())
    isolated = scenario["attribution"] == "namespace"
    report = analyze_capture(out / "capture.pcapng", scenario["capture_stderr"], set(scenario["helper_ports"]), isolated)
    # lsof saw these helper sockets directly, regardless of packet drops.
    log_ips = set(report["log_host_dns_answers"]) | log_host_addresses()
    remotes = scenario.get("helper_remote_endpoints", [])
    report = {"attribution": scenario["attribution"], "helper_ports_observed": len(scenario["helper_ports"]),
              "helper_remote_endpoints": remotes,
              "helper_sockets_to_log_host": [r for r in remotes if parse_address(r)[0] in log_ips], **report}
    print(json.dumps(report, indent=1))
    hellos = report["log_host_client_hellos"]
    if args.expect == "uploads" and not [h for h in hellos if h["helper"]]:
        raise SystemExit("FAIL: positive control shows no helper ClientHello for " + LOG_HOST)
    if args.expect == "none":
        # In a dedicated namespace every DNS query is the helper's; on a shared
        # host other software may resolve the name, so connections decide.
        if hellos or report["helper_segments_containing_log_host"] or report["helper_sockets_to_log_host"] \
                or [c for c in report["tcp_connects_to_log_host_answers"] if c["helper"]] \
                or (isolated and report["log_host_dns_queries"]):
            raise SystemExit("FAIL: capture contains " + LOG_HOST + " traffic")
        if report["dropped"]:
            raise SystemExit(f"INCONCLUSIVE: capture dropped {report['dropped']} packets")
        if not scenario.get("completed", True):
            raise SystemExit("INCONCLUSIVE: the scenario did not complete; see the timeline")
    print("PASS:", "helper log uploads visible" if args.expect == "uploads" else "no " + LOG_HOST + " ClientHello or connection")


def send_client_hello(host, port, server_name):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as conn:
        try:
            with context.wrap_socket(conn, server_hostname=server_name):
                pass
        except (ssl.SSLError, OSError):
            pass  # The sink never answers; only the ClientHello matters.


def selftest(args):
    """Positive and negative controls for the capture pipeline itself."""
    work = Path(tempfile.mkdtemp(prefix="nm-cap-selftest-", dir="/tmp"))
    pcap = work / "capture.pcapng"
    interfaces = args.interface or (["lo0"] if sys.platform == "darwin" else [])
    capturer = Capture(capture_command(pcap, interfaces), pcap, probe_target(interfaces))
    sinks = {"ipv4": Sink("127.0.0.1", 0), "ipv6": Sink("::1", 0)}
    try:
        for family, sink in sinks.items():
            host = "127.0.0.1" if family == "ipv4" else "::1"
            send_client_hello(host, sink.port, LOG_HOST)
        send_client_hello("::1", sinks["ipv6"].port, "decoy.invalid")
    finally:
        err = capturer.stop()
        for sink in sinks.values():
            sink.close()
    report = analyze_capture(pcap, err, set(), True)
    shutil.rmtree(work)
    print(json.dumps(report, indent=1))
    seen = {h["dst"] for h in report["log_host_client_hellos"]}
    failures = []
    if "127.0.0.1" not in seen:
        failures.append("IPv4 ClientHello not detected")
    if "::1" not in seen:
        failures.append("IPv6 ClientHello not detected")
    if report["client_hello_sni_all"].get("decoy.invalid") != 1 or len(report["log_host_client_hellos"]) != 2:
        failures.append("decoy SNI misclassified")
    if failures:
        raise SystemExit("FAIL: " + "; ".join(failures))
    print("PASS: IPv4 and IPv6 ClientHellos for", LOG_HOST, "detected on a non-standard port; decoy SNI not counted")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("selftest")
    s.add_argument("--interface", action="append", default=[])
    r = sub.add_parser("run")
    r.add_argument("--helper", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--idle", type=int, default=60)
    r.add_argument("--interface", action="append", default=[])
    r.add_argument("--seed-log-buffer", action="store_true", help="start from a non-empty logtail buffer (upgrade case)")
    r.add_argument("--log-sink", help="accept and drain TCP on ADDR:PORT, e.g. [::1]:443")
    a = sub.add_parser("analyze")
    a.add_argument("--out", required=True)
    a.add_argument("--expect", choices=("uploads", "none"), required=True)
    args = parser.parse_args()
    {"selftest": selftest, "run": run, "analyze": analyze}[args.command](args)


if __name__ == "__main__":
    main()
