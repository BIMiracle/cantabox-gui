#!/usr/bin/env python3
"""旁路由验证：在三个网络命名空间里搭“设备、旁路由、主路由”，看内核开了 auto-redirect、系统开关按设计设好之后，
设备的 TCP、UDP、DNS 是不是都经过内核；内核没了是不是断网而不是直连；停用后系统开关是不是原样。

用法（要 root，只能在 Linux 上跑）：
  sudo python3 scripts/test-gateway.py --kernels <放着 mihomo 和 sing-box 的目录>
  sudo python3 scripts/test-gateway.py --service <cantabox-gui 程序> --kernels <同上>

第一种直接起内核，系统开关和阻断规则由本脚本按设计来设。第二种（CI 用）起真正的 TUN 服务、按协议发
`Start`、`Stop`，系统开关和阻断规则由服务设，另外看服务被 `kill -9`、收到 SIGTERM 时是不是照样挡着。

网络全在自己建的命名空间里，不碰机器原来的网络。内核和服务进程里把 D-Bus 和 resolvectl 藏起来，
免得 sing-tun 去改机器本身的 DNS。第二种要用服务固定的 `/opt/cantabox` 和 `/run/cantabox-gui.sock`，
机器上已经装着的话直接退出、什么都不动。只用标准库。

看谁是谁：主路由那边的服务器把“你是从哪个地址来的”回给客户端——
10.77.0.2 说明经过了旁路由上的内核，10.77.0.10 说明设备的包被悄悄直连转发出去了。
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

PFX = f"cbxgw{os.getpid()}"
NS = {r: f"{PFX}{r}" for r in ("main", "gw", "dev", "wlan")}
MAIN_IP, GW_IP, DEV_IP, NET_IP = "10.77.0.1", "10.77.0.2", "10.77.0.10", "203.0.113.9"
# 旁路由上另一块网卡那边的网络（没被选中）
WLAN_GW_IP, WLAN_IP = "10.88.0.1", "10.88.0.2"
CTL = ("127.0.0.1", 9090, "test-secret")
PROCS = []
FAILED = []
# TUN 服务固定用的路径（`platform/linux.rs`）
SVC_DIR, SVC_SOCKET = "/opt/cantabox", "/run/cantabox-gui.sock"
SVC_UNIT = "/etc/systemd/system/cantabox-gui.service"

# ---- 在命名空间里跑的小程序：服务器、客户端 ----
SERVER = r"""
import socket, sys, threading
host, port, log = sys.argv[1], int(sys.argv[2]), open(sys.argv[3], "a", buffering=1)
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(50)
    while True:
        c, a = s.accept()
        try:
            c.settimeout(2); c.recv(100); c.sendall(("tcp from " + a[0] + "\n").encode()); log.write("tcp " + a[0] + "\n")
        except Exception: pass
        c.close()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, port))
    while True:
        d, a = s.recvfrom(100); s.sendto(("udp from " + a[0]).encode(), a); log.write("udp " + a[0] + "\n")
threading.Thread(target=udp, daemon=True).start(); tcp()
"""

CLIENT = r"""
import socket, struct, sys
kind, host, port, wait = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
def dns(name):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    return q
def skip(r, i):
    while True:
        n = r[i]
        if n & 0xC0 == 0xC0: return i + 2
        if n == 0: return i + 1
        i += n + 1
def parse(r):
    n = struct.unpack(">H", r[6:8])[0]
    i = skip(r, 12) + 4
    out = []
    for _ in range(n):
        i = skip(r, i)
        t, _, _, ln = struct.unpack(">HHIH", r[i:i + 10]); i += 10
        if t == 1 and ln == 4: out.append(".".join(map(str, r[i:i + 4])))
        i += ln
    return ",".join(out) or "none"
try:
    if kind == "tcp":
        s = socket.socket(); s.settimeout(wait); s.connect((host, port)); s.sendall(b"hi\n"); print(s.recv(100).decode().strip())
    elif kind == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(wait)
        for _ in range(3):
            try:
                s.sendto(b"hi", (host, port)); print(s.recvfrom(100)[0].decode()); break
            except socket.timeout: pass
        else: print("FAIL timeout")
    elif kind == "dns-udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(wait)
        for _ in range(2):
            try:
                s.sendto(dns("echo.test"), (host, port)); print(parse(s.recvfrom(512)[0])); break
            except socket.timeout: pass
        else: print("FAIL timeout")
    elif kind == "dns-tcp":
        s = socket.socket(); s.settimeout(wait); s.connect((host, port)); q = dns("echo.test")
        s.sendall(struct.pack(">H", len(q)) + q); n = struct.unpack(">H", s.recv(2))[0]; print(parse(s.recv(n)))
except Exception as e:
    print("FAIL", type(e).__name__, getattr(e, "errno", "") or "")
"""

SYSCTL_READ = r"""
import glob, json, os
out = {}
for pat in ("ipv4/ip_forward", "ipv4/conf/*/send_redirects", "ipv4/conf/*/rp_filter", "ipv4/conf/*/accept_redirects",
            "ipv4/conf/*/forwarding", "ipv6/conf/*/forwarding", "ipv6/conf/*/accept_ra"):
    for p in glob.glob("/proc/sys/net/" + pat):
        try: out[p[len("/proc/sys/net/"):]] = open(p).read().strip()
        except OSError: pass
print(json.dumps(out))
"""

HTTP = r"""
import json, sys, urllib.request
r = urllib.request.Request("http://127.0.0.1:9090" + sys.argv[1], headers={"Authorization": "Bearer test-secret"})
print(urllib.request.urlopen(r, timeout=2).read().decode())
"""


def say(ok, what, detail=""):
    print(f"{'通过' if ok else '不对'}  {what}{('：' + detail) if detail else ''}", flush=True)
    if not ok:
        FAILED.append(what)
    return ok


def sh(*cmd, ns=None, check=True):
    if ns:
        cmd = ("ip", "netns", "exec", NS[ns], *cmd)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stdout}{r.stderr}".strip())
    return (r.stdout + r.stderr).strip()


def py(ns, code, *args, timeout=15):
    try:
        r = subprocess.run(["ip", "netns", "exec", NS[ns], sys.executable, "-c", code, *args],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "FAIL timeout"
    return (r.stdout + r.stderr).strip().splitlines()[-1] if (r.stdout + r.stderr).strip() else "FAIL silent"


def client(kind, host, port, ns="dev", wait=2.0):
    return py(ns, CLIENT, kind, host, str(port), str(wait), timeout=wait * 4 + 5)


def background(ns, *cmd, log, wrap=False):
    """在命名空间里起一个后台进程。wrap：藏起 D-Bus 和 resolvectl，再清空环境"""
    if wrap:
        cmd = ("sh", "-c",
               "mount -t tmpfs tmpfs /run/dbus 2>/dev/null; mount -t tmpfs tmpfs /run/systemd/resolve 2>/dev/null;"
               ' exec env -i PATH=/nonexistent "$@"', "sh", *cmd)
    p = subprocess.Popen(["ip", "netns", "exec", NS[ns], *cmd], stdout=open(log, "a"), stderr=subprocess.STDOUT,
                         start_new_session=True)
    PROCS.append(p)
    return p


def stop(p, sig=signal.SIGTERM):
    if p.poll() is None:
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            pass
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()


# ---- 实验室 ----
def lab_up(work, rp_filter):
    for role, n in NS.items():
        sh("ip", "netns", "add", n)
        sh("ip", "link", "set", "lo", "up", ns=role)
    sh("ip", "link", "add", "br0", "type", "bridge", "stp_state", "0", "forward_delay", "0", ns="main")
    for role, ip in (("gw", GW_IP), ("dev", DEV_IP)):
        # 先用不会和本机重名的临时名字建好，搬进去再改成 eth0：宿主机上多半也有 eth0
        a, b = f"cb{os.getpid() % 10000}{role[0]}a", f"cb{os.getpid() % 10000}{role[0]}b"
        sh("ip", "link", "add", a, "type", "veth", "peer", "name", b)
        sh("ip", "link", "set", a, "netns", NS["main"])
        sh("ip", "link", "set", b, "netns", NS[role])
        sh("ip", "link", "set", a, "master", "br0", "up", ns="main")
        sh("ip", "link", "set", b, "name", "eth0", ns=role)
        sh("ip", "addr", "add", f"{ip}/24", "dev", "eth0", ns=role)
        sh("ip", "link", "set", "eth0", "up", ns=role)
    # 旁路由的第二块网卡 eth1，直连一个“别的网络”里的设备（没被选中的那块）
    a, b = f"cb{os.getpid() % 10000}wa", f"cb{os.getpid() % 10000}wb"
    sh("ip", "link", "add", a, "type", "veth", "peer", "name", b)
    sh("ip", "link", "set", a, "netns", NS["gw"])
    sh("ip", "link", "set", b, "netns", NS["wlan"])
    sh("ip", "link", "set", a, "name", "eth1", ns="gw")
    sh("ip", "link", "set", b, "name", "eth0", ns="wlan")
    sh("ip", "addr", "add", f"{WLAN_GW_IP}/24", "dev", "eth1", ns="gw")
    sh("ip", "addr", "add", f"{WLAN_IP}/24", "dev", "eth0", ns="wlan")
    sh("ip", "link", "set", "eth1", "up", ns="gw")
    sh("ip", "link", "set", "eth0", "up", ns="wlan")
    sh("ip", "route", "add", "default", "via", WLAN_GW_IP, ns="wlan")
    sh("ip", "addr", "add", f"{MAIN_IP}/24", "dev", "br0", ns="main")
    sh("ip", "link", "set", "br0", "up", ns="main")
    sh("ip", "addr", "add", f"{NET_IP}/32", "dev", "lo", ns="main")
    sh("ip", "route", "add", "default", "via", MAIN_IP, ns="gw")
    sh("ip", "route", "add", "default", "via", GW_IP, ns="dev")
    # 主路由回得去那个网络：直连泄漏时 TCP 也能看见
    sh("ip", "route", "add", "10.88.0.0/24", "via", GW_IP, ns="main")
    for key in ("all", "default", "eth0", "eth1"):
        sysctl_write("gw", f"ipv4/conf/{key}/rp_filter", str(rp_filter))
    log = os.path.join(work, "main-seen.log")
    open(log, "w").close()
    # 绑在“外网”地址上：UDP 的应答要从客户端发往的地址回来，绑 0.0.0.0 的话源地址会变成 10.77.0.1
    background("main", sys.executable, "-c", SERVER, NET_IP, "7000", log, log=os.path.join(work, "server-main.out"))
    background("gw", sys.executable, "-c", SERVER, "0.0.0.0", "2222", os.path.join(work, "gw-seen.log"),
               log=os.path.join(work, "server-gw.out"))
    time.sleep(0.5)
    return log


def lab_down(keep):
    for p in PROCS:
        stop(p, signal.SIGKILL)
    PROCS.clear()
    if keep:
        print(f"命名空间留着了：{', '.join(NS.values())}")
        return
    for n in NS.values():
        # 命名空间是本脚本建的，里面的进程只能是它起的（服务被单独杀掉时内核会留下来）
        for pid in sh("ip", "netns", "pids", n, check=False).split():
            if pid.isdigit():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        sh("ip", "netns", "del", n, check=False)


def sysctl_read(ns):
    return json.loads(py(ns, SYSCTL_READ))


def sysctl_write(ns, key, value):
    sh("sh", "-c", f"echo {value} > /proc/sys/net/{key}", ns=ns)


def rules(ns):
    return sh("ip", "rule", "show", ns=ns) + "\n" + sh("ip", "-6", "rule", "show", ns=ns)


# ---- 旁路由的系统开关：任务 16 的表，先在这里验证（实测过：mihomo 不动系统开关，sing-box 会改 rp_filter、
# ipv6 转发和 accept_ra 且不还原，所以起内核之前全记下来，停用时一起写回） ----
class Gateway:
    def __init__(self, dev="eth0", block=True):
        self.dev, self.block = dev, block

    def selector(self):
        # 本来没人转发：挡掉所有网卡进来的（`ip_forward` 是全局的）；本来就在转发（Docker 主机）：只挡选定的
        return ("not", "iif", "lo") if self.saved["ipv4/ip_forward"] == "0" else ("iif", self.dev)

    def on(self):
        self.saved = sysctl_read("gw")
        if self.block:
            for fam in ("-4", "-6"):
                sh("ip", fam, "rule", "add", "pref", "9120", *self.selector(), "lookup", "main",
                   "suppress_prefixlength", "0", ns="gw")
                sh("ip", fam, "rule", "add", "pref", "9121", *self.selector(), "unreachable", ns="gw")
        # 不动 send_redirects：有阻断规则时，设备的包不会从同一块网卡再转发出去，也就不会触发 ICMP 重定向
        # （去掉阻断规则的反证里，设备的路由也没被带走，见 --no-block）
        sysctl_write("gw", "ipv4/ip_forward", "1")

    def off(self):
        # ip_forward 最先写回：写它会连带改别的开关；然后按原值逐个写
        sysctl_write("gw", "ipv4/ip_forward", self.saved["ipv4/ip_forward"])
        now = sysctl_read("gw")
        for k, v in self.saved.items():
            if now.get(k) != v:
                try:
                    sysctl_write("gw", k, v)
                except RuntimeError:
                    pass
        if self.block:
            for fam in ("-4", "-6"):
                for pref in ("9120", "9121"):
                    sh("ip", fam, "rule", "del", "pref", pref, ns="gw", check=False)


# ---- 内核 ----
MIHOMO = """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
external-controller: 127.0.0.1:9090
secret: test-secret
hosts:
  echo.test: 203.0.113.9
dns:
  enable: true
  enhanced-mode: normal
  nameserver: [10.77.0.1]
tun:
  enable: true
  stack: system
  device: cbxtun
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  dns-hijack: ["any:53"]
  FILTER  # 只管选定网卡的办法，见 --filter
rules:
  - MATCH,DIRECT
"""


def singbox_config(filt="exclude"):
    tun = {"exclude": {"exclude_interface": ["eth1"]}, "include": {"include_interface": ["eth0"]}, "none": {}}[filt]
    return json.dumps({
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "hosts", "tag": "h", "predefined": {"echo.test": "203.0.113.9"}}], "final": "h"},
        "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                      "auto_route": True, "auto_redirect": True, "stack": "system",
                      "interface_name": "cbxtun", **tun}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"auto_detect_interface": True, "final": "direct", "rules": [{"port": 53, "action": "hijack-dns"}]},
        "experimental": {"clash_api": {"external_controller": f"{CTL[0]}:{CTL[1]}", "secret": CTL[2]}},
    }, indent=1)


def tun_ready(kind, wait=30, alive=lambda: True):
    """经控制接口等到内核的 TUN 建好"""
    end = time.time() + wait
    while time.time() < end:
        if not alive():
            return False
        out = py("gw", HTTP, "/configs" if kind == "mihomo" else "/version", timeout=5)
        try:
            got = json.loads(out)
        except ValueError:
            got = {}
        # mihomo 的控制接口先开、TUN 后建：要等 tun.enable 变 true；sing-box 应答就是都好了
        if (got.get("tun", {}).get("enable") is True) if kind == "mihomo" else "version" in got:
            time.sleep(0.5)
            return True
        time.sleep(0.3)
    return False


class Core:
    def __init__(self, kind, bins, work, filt="exclude"):
        self.kind, self.bins, self.work, self.n, self.p, self.filter = kind, bins, work, 0, None, filt

    def start(self):
        self.n += 1
        home = os.path.join(self.work, f"{self.kind}-home")
        os.makedirs(home, exist_ok=True)
        if self.kind == "mihomo":
            cfg = os.path.join(home, "config.yaml")
            line = {"exclude": "exclude-interface: [eth1]", "include": "include-interface: [eth0]", "none": "#"}[self.filter]
            open(cfg, "w").write(MIHOMO.replace("FILTER", line))
            cmd = [os.path.join(self.bins, "mihomo"), "-d", home, "-f", cfg]
        else:
            cfg = os.path.join(home, "config.json")
            open(cfg, "w").write(singbox_config(self.filter))
            cmd = [os.path.join(self.bins, "sing-box"), "--disable-color", "run", "-c", cfg, "-D", home]
        self.log = os.path.join(self.work, f"{self.kind}-{self.n}.log")
        self.p = background("gw", *cmd, log=self.log, wrap=True)
        return self.ready()

    def ready(self, wait=30):
        return tun_ready(self.kind, wait, alive=lambda: self.p.poll() is None)

    def tail(self, n=25):
        try:
            return "".join(open(self.log).readlines()[-n:])
        except OSError:
            return ""


def seen_since(log, mark):
    return open(log).read().splitlines()[mark:]


def other_network(seen, when):
    """没选中的那块网卡那边：出不去、也用不上本机的代理和 DNS"""
    mark = len(seen_since(seen, 0))
    t, u = client("tcp", NET_IP, 7000, ns="wlan"), client("udp", NET_IP, 7000, ns="wlan")
    say(t.startswith("FAIL") and u.startswith("FAIL"), f"{when}，别的网卡那边出不去", f"{t} / {u}")
    q = client("dns-udp", WLAN_GW_IP, 53, ns="wlan")
    say(q.startswith("FAIL"), f"{when}，别的网卡那边用不了本机的 DNS 劫持", q)
    time.sleep(0.5)
    leaked = [x for x in seen_since(seen, mark) if WLAN_IP in x or GW_IP in x]
    say(not leaked, f"{when}，主路由没有收到来自别的网络的包", ",".join(leaked))


HOLD = r"""
import socket, sys, time
s = socket.socket(); s.settimeout(3); s.connect((sys.argv[1], 7000)); time.sleep(1.5); s.sendall(b"hi"); s.recv(100)
"""


def own_traffic_uses_core():
    """旁路由自己发出的连接要在内核的连接列表里（不能因为限了网卡就绕开内核直连）"""
    hold = subprocess.Popen(["ip", "netns", "exec", NS["gw"], sys.executable, "-c", HOLD, NET_IP])
    time.sleep(0.7)
    out = py("gw", HTTP, "/connections", timeout=5)
    hold.wait(10)
    try:
        conns = json.loads(out).get("connections") or []
    except ValueError:
        conns = []
    mine = [c for c in conns if c["metadata"].get("destinationIP") == NET_IP
            and c["metadata"].get("sourceIP") not in (DEV_IP, WLAN_IP) and c["metadata"].get("network") == "tcp"]
    brief = [(c["metadata"].get("network"), c["metadata"].get("sourceIP"), c["metadata"].get("destinationPort")) for c in conns]
    say(bool(mine), "旁路由自己的连接经过内核", "" if mine else str(brief))


# ---- 检查项：两种模式共用 ----
def forwarding_checks(seen):
    """内核在跑时（第 1–3 条）"""
    # 1. 设备的 TCP、UDP 到“外网”
    say(client("tcp", NET_IP, 7000) == f"tcp from {GW_IP}", "设备的 TCP 经过内核", client("tcp", NET_IP, 7000))
    say(client("udp", NET_IP, 7000) == f"udp from {GW_IP}", "设备的 UDP 经过内核", client("udp", NET_IP, 7000))
    # 2. DNS：设备把旁路由当 DNS
    for kind in ("dns-udp", "dns-tcp"):
        r = client(kind, GW_IP, 53)
        say(r == NET_IP, f"设备向旁路由查 DNS（{kind[4:]}）", r)
    # 3. 设备连旁路由本机的服务；旁路由自己上网
    say(client("tcp", GW_IP, 2222) == f"tcp from {DEV_IP}", "设备连旁路由本机的服务", client("tcp", GW_IP, 2222))
    say(client("tcp", NET_IP, 7000, ns="gw") == f"tcp from {GW_IP}", "旁路由自己上网", client("tcp", NET_IP, 7000, ns="gw"))
    own_traffic_uses_core()
    other_network(seen, "内核在跑时")


def blocked_checks(seen, mark, when):
    """第 4 条：没有内核时新连接和原来的 UDP 都不通，主路由也看不到设备的地址"""
    time.sleep(1)
    t, u = client("tcp", NET_IP, 7000), client("udp", NET_IP, 7000)
    say(t.startswith("FAIL"), f"{when}设备的 TCP 不通", t)
    say(u.startswith("FAIL"), f"{when}设备的 UDP 不通", u)
    time.sleep(1)
    leaked = [x for x in seen_since(seen, mark) if DEV_IP in x]
    say(not leaked, "主路由没有看到设备的地址（没有悄悄直连）", ",".join(leaked))
    route = sh("ip", "route", "get", NET_IP, ns="dev")
    say(f"via {GW_IP}" in route, "设备的路由仍经过旁路由（没被重定向带走）", route.splitlines()[0])
    other_network(seen, when)


def restored_checks():
    """第 5 条：内核回来，设备不用动"""
    say(client("tcp", NET_IP, 7000) == f"tcp from {GW_IP}", "设备的 TCP 恢复", client("tcp", NET_IP, 7000))
    say(client("udp", NET_IP, 7000) == f"udp from {GW_IP}", "设备的 UDP 恢复", client("udp", NET_IP, 7000))


def unchanged_checks(before, rules_before):
    """第 6 条：停用后系统开关和策略路由原样"""
    time.sleep(0.5)
    after, rules_after = sysctl_read("gw"), rules("gw")
    diff = {k: (before.get(k), after.get(k)) for k in set(before) | set(after) if before.get(k) != after.get(k)}
    say(not diff, "停用后系统开关与开始前相同", str(diff) if diff else "")
    # 策略路由。sing-box 的自动重定向会在优先级 1 放一条指向随机表的规则，被 kill -9 后没人清（上游的行为，
    # 那张表里没有出网的路由，不会直连），单独列出来，不算在“没还原”里
    stray = re.compile(r"^1:\s+from all lookup \d{6,}$")
    lines = lambda text: [x for x in text.splitlines() if x.strip() and not stray.match(x)]
    left = [x for x in rules_after.splitlines() if stray.match(x)]
    say(lines(rules_after) == lines(rules_before), "停用后策略路由与开始前相同",
        "" if lines(rules_after) == lines(rules_before) else rules_after)
    if left:
        print(f"  被 kill -9 的内核留下 {len(left)} 条优先级 1 的规则（上游的行为，表里没有出网路由）")


def switched(before, now):
    changed = {k: (before.get(k), now.get(k)) for k in now if before.get(k) != now.get(k)}
    print("  开着旁路由时变了的开关：" + (", ".join(f"{k} {a}→{b}" for k, (a, b) in sorted(changed.items())) or "没有"))


# ---- 直接起内核 ----
def scenario(kind, rp, bins, args):
    work = tempfile.mkdtemp(prefix="cbxgw-")
    print(f"\n=== {kind}，rp_filter={rp}，阻断规则={'有' if args.block else '无（反证：内核被杀后应当直连）'}")
    seen = lab_up(work, rp)
    gw = Gateway(block=args.block)
    core = Core(kind, bins, work, args.filter)
    try:
        before, rules_before = sysctl_read("gw"), rules("gw")
        gw.on()
        if not say(core.start(), "内核起来了、TUN 建好了"):
            print(core.tail())
            return
        forwarded = sysctl_read("gw")
        forwarding_checks(seen)
        # 4. 内核被杀
        mark = len(seen_since(seen, 0))
        core.p.kill()
        core.p.wait()
        blocked_checks(seen, mark, "内核被杀后")
        # 5. 内核再起来
        if say(core.start(), "内核重新起来"):
            restored_checks()
        else:
            print(core.tail())
        # 6. 停用：内核正常退出，系统开关还原
        stop(core.p)
        gw.off()
        unchanged_checks(before, rules_before)
        switched(before, forwarded)
    finally:
        lab_down(args.keep)
        shutil.rmtree(work, ignore_errors=True) if not args.keep else print(f"日志在 {work}")


# ---- 经 TUN 服务（协议见 `src/service/mod.rs`：一个连接一行 JSON 请求、一行应答） ----
def call(req, wait=10, show=True):
    """应答原样解析；连不上、超时、解析不了都给 {"IoError": 说明}，不抛异常"""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(wait)
    data = b""
    try:
        s.connect(SVC_SOCKET)
        s.sendall(json.dumps(req).encode() + b"\n")
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        out = json.loads(data)
    except (OSError, ValueError) as e:
        out = {"IoError": f"{type(e).__name__}: {e}，收到 {data!r}"}
    finally:
        s.close()
    if show:
        name = req if isinstance(req, str) else next(iter(req))
        print(f"  {name} → {data.decode(errors='replace').strip() or out}")
    return out


def answer(resp, kind):
    """应答是这一种就给出里面的东西，不是给 None"""
    return resp.get(kind) if isinstance(resp, dict) else None


def service_config(kind):
    """托盘发给服务的配置。旁路由的那几样（auto-redirect、网卡名、排除的网卡）由服务写"""
    if kind != "mihomo":
        return singbox_config("none")
    return json.dumps({
        "mixed-port": 7890, "mode": "rule", "log-level": "info", "ipv6": True,
        "hosts": {"echo.test": NET_IP},
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "normal", "nameserver": [MAIN_IP]},
        "tun": {"enable": True, "stack": "system"},
        "rules": ["MATCH,DIRECT"],
    })


class Service:
    def __init__(self, work):
        self.work, self.p, self.logs = work, None, []

    def start(self):
        log = os.path.join(self.work, f"service-{len(self.logs) + 1}.log")
        self.logs.append(log)
        self.p = background("gw", f"{SVC_DIR}/bin/cantabox-gui", "service", "--owner-uid", "0", log=log, wrap=True)
        end, last = time.time() + 20, None
        while time.time() < end and self.p.poll() is None:
            last = call("Hello", 5, show=False)
            if answer(last, "Hello"):
                print(f"  服务起来了：{last}")
                return True
            time.sleep(0.2)
        print(f"  服务没应答：{last}，退出码 {self.p.poll()}")
        return False

    def signal(self, sig):
        """像 systemd（`KillMode=control-group`）那样发给服务和它起的内核。10 秒内服务没退给 False"""
        try:
            os.killpg(self.p.pid, sig)
        except ProcessLookupError:
            pass
        try:
            self.p.wait(10)
            return True
        except subprocess.TimeoutExpired:
            return False

    def start_core(self, kind):
        """发 `Start`，等到 TUN 建好。返回内核的 pid，没成给 None"""
        req = {"Start": {"flavor": "mihomo" if kind == "mihomo" else "singbox", "config": service_config(kind),
                         "port": CTL[1], "secret": CTL[2], "en": False, "gateway": "eth0"}}
        got = answer(call(req, 90), "Started")
        if not say(got is not None, "服务按 Start 起了内核"):
            return None
        # 实验室里没有防火墙，有提示就是认错了
        say(got.get("note") is None, "没有多余的防火墙提示", got.get("note") or "")
        if not say(tun_ready(kind), "内核起来了、TUN 建好了"):
            return None
        return got["pid"]


def alive(pid):
    try:
        return open(f"/proc/{pid}/stat").read().rsplit(") ", 1)[1][0] not in "ZX"
    except OSError:
        return False


def kept(when):
    """没有停用过：阻断规则、记录、转发开关都还在"""
    missing = [f"ip {fam} 的 {pref}" for fam in ("-4", "-6") for pref in ("9120", "9121")
               if not re.search(rf"^{pref}:", sh("ip", fam, "rule", "show", ns="gw"), re.M)]
    say(not missing, f"{when}阻断规则还在", "没有 " + "、".join(missing) if missing else "")
    say(os.path.exists(f"{SVC_DIR}/gateway.json"), f"{when}原值的记录还在")
    forward = sysctl_read("gw").get("ipv4/ip_forward")
    say(forward == "1", f"{when}没有把转发开关写回去", f"ip_forward={forward}")


def dump(svc):
    """出错时够定位的东西"""
    files = [*svc.logs, f"{SVC_DIR}/mihomo/kernel.log", f"{SVC_DIR}/singbox/kernel.log", f"{SVC_DIR}/gateway.json"]
    for path in files:
        try:
            tail = "".join(open(path, errors="replace").readlines()[-40:])
        except OSError as e:
            tail = str(e)
        print(f"--- {path}\n{tail}")
    for cmd in (("ip", "-4", "rule", "show"), ("ip", "-6", "rule", "show"), ("cat", "/proc/sys/net/ipv4/ip_forward"),
                ("ip", "addr"), ("ip", "netns", "pids", NS["gw"])):
        try:
            out = sh(*cmd, ns=None if cmd[1] == "netns" else "gw", check=False)
        except Exception as e:  # 查不出来也别盖掉原来的问题
            out = str(e)
        print(f"--- {' '.join(cmd)}\n{out}")


def service_scenario(kind, rp, args):
    work = tempfile.mkdtemp(prefix="cbxgw-")
    print(f"\n=== 经 TUN 服务：{kind}，rp_filter={rp}")
    seen = lab_up(work, rp)
    svc = Service(work)
    failed, done = len(FAILED), False
    try:
        for name in ("mihomo", "singbox"):
            shutil.rmtree(f"{SVC_DIR}/{name}", ignore_errors=True)
        if os.path.exists(f"{SVC_DIR}/gateway.json"):
            os.remove(f"{SVC_DIR}/gateway.json")
        # 新命名空间的 IPv4 开关照抄宿主机（装了 Docker 的机器 ip_forward 是 1）：按没开过转发的机器来
        sysctl_write("gw", "ipv4/ip_forward", "0")
        before, rules_before = sysctl_read("gw"), rules("gw")
        if not say(svc.start(), "服务起来了"):
            return
        pid = svc.start_core(kind)
        if pid is None:
            return
        forwarded = sysctl_read("gw")
        forwarding_checks(seen)

        print("  -- kill -9 内核")
        mark = len(seen_since(seen, 0))
        os.kill(pid, signal.SIGKILL)
        blocked_checks(seen, mark, "内核被杀后")
        status = answer(call("Status"), "Status")
        say(bool(status) and not status["running"], "服务知道内核没了")
        kept("内核被杀后")
        pid = svc.start_core(kind)
        if pid is None:
            return
        restored_checks()

        print("  -- kill -9 服务")
        mark = len(seen_since(seen, 0))
        svc.signal(signal.SIGKILL)
        blocked_checks(seen, mark, "服务被杀后")
        kept("服务被杀后")
        # systemd 会把它拉起来：起来本身不能放行，托盘接着发 Start
        if not say(svc.start(), "服务重新起来"):
            return
        t = client("tcp", NET_IP, 7000)
        say(t.startswith("FAIL"), "服务重新起来、还没有内核时设备仍不通", t)
        kept("服务重新起来后")
        pid = svc.start_core(kind)
        if pid is None:
            return
        restored_checks()

        print("  -- SIGTERM 服务（systemctl stop、重装）")
        mark = len(seen_since(seen, 0))
        say(svc.signal(signal.SIGTERM), "服务收到 SIGTERM 后按时退出")
        say(not alive(pid), "服务停掉后内核也退了")
        blocked_checks(seen, mark, "服务停掉后")
        kept("服务停掉后")

        print("  -- 重装后关掉旁路由（Stop）")
        if not say(svc.start(), "服务再次起来"):
            return
        say(call("Stop", 30) == "Ok", "服务应答了 Stop")
        unchanged_checks(before, rules_before)
        say(not os.path.exists(f"{SVC_DIR}/gateway.json"), "停用后原值的记录删掉了")
        switched(before, forwarded)
        done = True
    finally:
        # 中途返回、抛异常也打出来：第一次在 CI 上跑挂了只有日志可看
        if not done or len(FAILED) > failed:
            dump(svc)
        lab_down(args.keep)
        shutil.rmtree(work, ignore_errors=True) if not args.keep else print(f"日志在 {work}")


def install(program, kernels):
    """按装好的样子摆进 `/opt/cantabox`。机器上已经有 CantaBox 的 TUN 服务就退出，绝不动别人装的"""
    found = [p for p in (SVC_DIR, SVC_SOCKET, SVC_UNIT) if os.path.lexists(p)]
    if found:
        sys.exit(f"拒绝运行：{'、'.join(found)} 已经存在，这台机器上可能装着 CantaBox")
    os.makedirs(os.path.dirname(SVC_DIR), exist_ok=True)
    os.mkdir(SVC_DIR, 0o755)
    try:
        os.mkdir(f"{SVC_DIR}/bin", 0o755)
        files = [(program, "cantabox-gui")] + [(os.path.join(kernels, n), n) for n in os.listdir(kernels)]
        for src, name in files:
            if os.path.isfile(src):
                shutil.copy(src, f"{SVC_DIR}/bin/{name}")
                os.chmod(f"{SVC_DIR}/bin/{name}", 0o755)
    except BaseException:
        uninstall()
        raise


def uninstall():
    """只在 `install` 建过之后调"""
    shutil.rmtree(SVC_DIR, ignore_errors=True)
    try:
        os.remove(SVC_SOCKET)
    except FileNotFoundError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernels", required=True, help="放着 mihomo 和 sing-box 的目录")
    ap.add_argument("--service", metavar="程序", help="经这个 cantabox-gui 的 TUN 服务跑（会用 /opt/cantabox）")
    ap.add_argument("--only", choices=["mihomo", "sing-box"])
    ap.add_argument("--no-block", dest="block", action="store_false", help="不加阻断规则（反证用）")
    ap.add_argument("--filter", choices=["exclude", "include", "none"], default="exclude",
                    help="内核怎么限定网卡：exclude 排除没选中的（用这个）；include 会让本机自己的流量绕开内核，none 别的网络能用本机代理（两种反证）")
    ap.add_argument("--rp", type=int, nargs="*", default=[1, 2], help="旁路由上 rp_filter 的取值")
    ap.add_argument("--keep", action="store_true", help="不删命名空间和日志，方便查")
    args = ap.parse_args()
    if args.service and (not args.block or args.filter != "exclude"):
        ap.error("--no-block、--filter 是直接起内核时的反证，不能和 --service 一起用")
    if sys.platform != "linux" or os.geteuid() != 0:
        sys.exit("要在 Linux 上用 root 运行")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(1))
    if args.service:
        install(args.service, args.kernels)
    try:
        for kind in ([args.only] if args.only else ["mihomo", "sing-box"]):
            for rp in args.rp:
                kind_name = kind.replace("-", "") if kind == "sing-box" else kind
                if args.service:
                    service_scenario(kind_name, rp, args)
                else:
                    scenario(kind_name, rp, args.kernels, args)
    finally:
        lab_down(args.keep)
        if args.service:
            uninstall()
    print("\n全部通过" if not FAILED else f"\n有 {len(FAILED)} 项不对：{'；'.join(dict.fromkeys(FAILED))}")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
