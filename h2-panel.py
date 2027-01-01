#!/usr/bin/env python3
# Hysteria 2 信息面板，可选 VLESS REALITY 双协议模式

import base64
import json
import os
import secrets
import socket
import ssl
import subprocess
import threading
import urllib.request
from html import escape as html_escape
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 面板配置文件路径,由安装脚本写入
ENV_PATH = os.environ.get("PANEL_ENV", "/etc/hysteria/panel.env")
# systemd 服务名,用于显示运行状态
HYSTERIA_UNIT = "hysteria-server.service"
DUAL_HY2_UNIT = "hy2-vless-hy2.service"
XRAY_UNIT = "hy2-vless-xray.service"
XRAY_BIN = "/usr/local/lib/hy2-vless/xray"
# 客户端安装包缓存目录,按版本号分文件保存
CLIENT_CACHE_DIR = "/var/lib/h2-panel/clients"
# 访问 GitHub API 必须带 User-Agent,否则会被拒绝
GITHUB_UA = "h2-panel"

# 各平台对应的 GitHub 仓库,以及如何从 latest 资源列表里挑出正确安装包
CLIENT_SPECS = {
    "windows": {
        "repo": "clash-verge-rev/clash-verge-rev",
        "label": "Windows 64 位",
    },
    "linux": {
        "repo": "clash-verge-rev/clash-verge-rev",
        "label": "Linux 64 位 deb",
    },
    "android": {
        "repo": "MetaCubeX/ClashMetaForAndroid",
        "label": "安卓 64 位",
    },
}


def load_env(path):
    """读取 KEY=VALUE 配置,等号后的内容原样作为值(密码可含特殊字符)"""
    data = {}
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if line.lstrip().startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            data[key.strip()] = value
    return data


def bytes_to_mib(num):
    """把字节换算成 MiB 字符串,失败时返回 --"""
    try:
        return "%.2f" % (float(num) / 1024.0 / 1024.0)
    except (TypeError, ValueError):
        return "--"


def fetch_traffic(url, password):
    """从本机 Hysteria 流量 API 汇总所有用户的 tx/rx,单位字节"""
    try:
        req = urllib.request.Request(url, headers={"Authorization": password.encode("utf-8")})
        with urllib.request.urlopen(req, timeout=3) as resp:
            payload = json.loads(resp.read().decode("utf-8") or "{}")
        tx_total = 0
        rx_total = 0
        for item in payload.values():
            tx_total += int(item.get("tx") or 0)
            rx_total += int(item.get("rx") or 0)
        return tx_total, rx_total
    except (OSError, HTTPException, ValueError, TypeError, AttributeError):
        return None, None


def fetch_xray_traffic():
    """只读 VLESS 入站的累计流量。Xray 会省略值为 0 的 value 字段。"""
    prefix = "inbound>>>vless>>>traffic>>>"
    try:
        output = subprocess.check_output(
            [XRAY_BIN, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", prefix],
            stderr=subprocess.DEVNULL, timeout=4,
        )
        stats = {s["name"]: int(s.get("value", 0)) for s in json.loads(output)["stat"]}
        return stats[prefix + "uplink"], stats[prefix + "downlink"]
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        return None, None


def service_running(unit):
    """检查指定的 systemd 服务是否处于 active"""
    try:
        return subprocess.call(
            ["systemctl", "is-active", "--quiet", unit],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        ) == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def match_client_asset(kind, name):
    """按文件名特征匹配官方安装包,不写死版本号"""
    if kind == "windows":
        return name.endswith("_x64-setup.exe") and "fixed_webview2" not in name
    if kind == "linux":
        return name.endswith("_amd64.deb") and not name.endswith(".sig")
    if kind == "android":
        return name.endswith(".apk") and "arm64-v8a" in name
    return False


def github_latest(repo):
    """拉取指定仓库的最新正式版 Release JSON"""
    url = "https://api.github.com/repos/%s/releases/latest" % repo
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": GITHUB_UA,
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def pick_client_asset(kind):
    """从 latest 接口选出对应平台的下载地址和文件名"""
    spec = CLIENT_SPECS[kind]
    data = github_latest(spec["repo"])
    tag = data.get("tag_name") or "latest"
    for asset in data.get("assets") or []:
        name = asset.get("name") or ""
        url = asset.get("browser_download_url") or ""
        if url and match_client_asset(kind, name):
            return tag, name, url
    raise LookupError("未找到 %s 的官方安装包" % kind)


def ensure_client_file(kind, cache_dir=CLIENT_CACHE_DIR):
    """懒加载: 本地没有该版本则由服务器从 GitHub 下载并缓存"""
    os.makedirs(cache_dir, exist_ok=True)
    tag, name, url = pick_client_asset(kind)
    dest = os.path.join(cache_dir, "%s-%s-%s" % (kind, tag, name))
    if os.path.isfile(dest) and os.path.getsize(dest) > 0:
        return dest, name
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": GITHUB_UA})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp, open(tmp, "wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
        os.replace(tmp, dest)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return dest, name


SSH_STATUS_SOCKET = "/run/hy2-vless-sshd.sock"


def read_ssh_status():
    """双协议面板只接收固定查询的输出，不能向 Fail2ban 发送管理命令。"""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(SSH_STATUS_SOCKET)
        with sock.makefile("rb") as stream:
            return stream.read(1024 * 1024)


def fail2ban_status(dual=False):
    """读取 sshd 防护状态，保留 IPv6 地址中的冒号。"""
    if not service_running("fail2ban"):
        return {"ok": False, "reason": "Fail2ban 未安装或未运行"}
    try:
        if dual:
            out = read_ssh_status()
        else:
            out = subprocess.check_output(
                ["fail2ban-client", "status", "sshd"], stderr=subprocess.DEVNULL, timeout=5,
            )
    except (OSError, subprocess.SubprocessError):
        return {"ok": False, "reason": "无法读取 Fail2ban 的 SSH 封禁状态"}
    values = {}
    for line in out.decode("utf-8", errors="replace").splitlines():
        name, _, value = line.partition(":")
        for key in ("Currently banned", "Total banned", "Banned IP list"):
            if name.rstrip().endswith(key):
                values[key] = value.strip()
    current = values.get("Currently banned", "")
    total = values.get("Total banned", "")
    ips = values.get("Banned IP list", "").split()
    if not current.isdecimal() or not total.isdecimal() or current != str(len(ips)):
        return {"ok": False, "reason": "未取得完整的 sshd 封禁列表，请检查 Fail2ban 配置"}
    return {"ok": True, "current": current, "total": total, "ips": ips}


def render_ban_block(dual=False):
    """生成 SSH 黑名单卡片 HTML"""
    info = fail2ban_status(dual)
    if not info["ok"]:
        return (
            '<div class="card dlbox">'
            '<div style="font-size:16px;font-weight:650;margin-bottom:8px">SSH 黑名单</div>'
            '<p class="foot" style="margin:0">%s。</p>'
            "</div>"
        ) % html_escape(info["reason"])
    if info["ips"]:
        chips = "".join(
            '<span class="ip">%s</span>' % html_escape(ip) for ip in info["ips"]
        )
    else:
        chips = '<span class="foot">当前没有被封禁的 IP</span>'
    return (
        '<div class="card dlbox">'
        '<div style="font-size:16px;font-weight:650;margin-bottom:8px">SSH 黑名单</div>'
        '<div class="stats">'
        '<div class="stat"><span>当前封禁</span><b>%s</b></div>'
        '<div class="stat"><span>累计封禁</span><b>%s</b></div>'
        "</div>"
        '<div class="iplist">%s</div>'
        '<p class="foot" style="margin:12px 0 0">来自 fail2ban 的 sshd 监狱,防止 SSH 暴力破解。</p>'
        "</div>"
    ) % (html_escape(info["current"]), html_escape(info["total"]), chips)


def render_qr(url):
    """通过标准输入传递链接，避免其他用户在进程列表中看到密钥。"""
    try:
        out = subprocess.check_output(
            ["qrencode", "-t", "SVG", "-o", "-"],
            input=url.encode("utf-8"), stderr=subprocess.DEVNULL, timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return '<p class="foot">二维码生成失败，请复制链接。</p>'
    return '<img class="qr" alt="扫码导入" src="data:image/svg+xml;base64,%s">' % (
        base64.b64encode(out).decode("ascii")
    )


class PanelState:
    """进程内配置与证书缓存,供请求处理和 TLS 热加载使用"""

    def __init__(self, env):
        self.env = env
        # 监听端口,默认 18080
        self.port = int(env.get("PANEL_PORT") or "18080")
        # 双协议模式下，面板登录密码与 Hysteria 连接密码分开管理
        self.password = env.get("PANEL_PASSWORD") or ""
        # 订阅路径中的随机 token,Clash 靠它拿到 yaml
        self.token = env.get("SUB_TOKEN") or ""
        if not self.password or not self.token:
            raise ValueError("请设置面板密码和订阅令牌")
        # 客户端配置文件绝对路径
        self.yaml_path = env.get("H2_YAML") or "/etc/hysteria/h2.yaml"
        # 展示用的服务器地址(域名或 IP)
        self.server_host = env.get("SERVER_HOST") or ""
        # Hysteria 连接端口
        self.server_port = env.get("SERVER_PORT") or "443"
        # 本机流量 API
        self.traffic_url = env.get("TRAFFIC_URL") or "http://127.0.0.1:9999/traffic"
        # 是否启用 HTTPS
        self.use_tls = env.get("USE_TLS") == "1"
        self.cert_file = env.get("CERT_FILE") or ""
        self.key_file = env.get("KEY_FILE") or ""
        self.dual = bool(env.get("VLESS_URI"))
        if self.dual:
            if not self.use_tls:
                raise ValueError("双协议面板必须启用 HTTPS")
            for key in ("HY2_PASSWORD", "HY2_URI", "VLESS_PORT", "VLESS_SNI", "SERVER_HOST"):
                if not env.get(key):
                    raise ValueError("缺少双协议面板配置项 " + key)
        self.hy2_password = env["HY2_PASSWORD"] if self.dual else self.password
        self.hy2_unit = DUAL_HY2_UNIT if self.dual else HYSTERIA_UNIT
        self.cache_dir = "/var/cache/hy2-vless-panel" if self.dual else CLIENT_CACHE_DIR
        self.cert_mtime = None
        self.ssl_context = None
        # 证书热加载时避免多线程同时 load
        self.cert_lock = threading.Lock()

    def public_scheme(self):
        """对外打印/页面使用的协议"""
        return "https" if self.use_tls else "http"

    def sub_filename(self):
        """Clash 导入订阅时用作配置名称,用域名或 IP,避免显示成 h2.yaml"""
        host = self.server_host or "h2"
        safe = []
        for ch in host:
            if ch.isalnum() or ch in ".-_":
                safe.append(ch)
            else:
                safe.append("_")
        return "".join(safe) + ".yaml"

    def sub_url(self):
        """Clash 订阅完整 URL"""
        host = self.server_host
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        return "%s://%s:%s/%s/h2.yaml" % (
            self.public_scheme(),
            host,
            self.port,
            self.token,
        )

    def reload_cert_if_needed(self):
        """证书文件更新后重新加载,ACME 续期后不必重启面板"""
        if not self.use_tls or not self.cert_file or not self.key_file:
            return
        with self.cert_lock:
            try:
                mtime = (os.stat(self.cert_file).st_mtime_ns, os.stat(self.key_file).st_mtime_ns)
                if mtime == self.cert_mtime:
                    return
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(self.cert_file, self.key_file)
            except OSError:
                # 续期时两个文件可能先后替换。保留可用证书，下次连接时再试。
                return
            self.ssl_context = ctx
            self.cert_mtime = mtime


STATE = None


def check_basic_auth(header_value, password):
    """校验 HTTP Basic,只比对密码,用户名随意"""
    if not password or not header_value or not header_value.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(header_value[6:], validate=True)
    except ValueError:
        return False
    _, sep, supplied = decoded.partition(b":")
    return bool(sep) and secrets.compare_digest(supplied, password.encode("utf-8"))


def render_node(title, running, traffic, fields, link_id="", uri=""):
    """各协议独立显示服务状态、统计和导入操作。"""
    status = '<span class="status ok">运行中</span>' if running else '<span class="status bad">已停止</span>'
    tx, rx = (bytes_to_mib(value) for value in traffic)
    rows = "".join(
        '<div class="row"><dt>%s</dt><dd>%s</dd></div>' % (label, html_escape(str(value)))
        for label, value in fields
    )
    if uri:
        actions = f"""
        <div class="actions">
          <button type="button" data-copy="{link_id}">复制分享链接</button>
          <details>
            <summary>分享链接和二维码</summary>
            <code id="{link_id}">{html_escape(uri)}</code>
            {render_qr(uri)}
          </details>
        </div>"""
    else:
        actions = ""
    return f"""
    <section class="card node">
      <div class="top"><h2>{title}</h2>{status}</div>
      <div class="stats">
        <div class="stat"><span>上行</span><b>{tx} MiB</b></div>
        <div class="stat"><span>下行</span><b>{rx} MiB</b></div>
      </div>
      <dl>{rows}</dl>
      {actions}
    </section>"""


def render_page(state):
    """仅在面板认证通过后生成包含连接信息的页面。"""
    hy2_fields = [("服务器", state.server_host), ("UDP 端口", state.server_port)]
    if state.dual:
        hy2_fields.append(("SNI", state.server_host))
        interval = state.env.get("HY2_HOP_INTERVAL")
        if "-" in state.server_port and interval:
            hy2_fields.append(("跳跃间隔", f"{interval} 秒"))
        elif "-" not in state.server_port:
            hy2_fields.append(("端口跳跃", "未启用"))
    hy2 = render_node(
        "Hysteria 2", service_running(state.hy2_unit),
        fetch_traffic(state.traffic_url, state.hy2_password),
        hy2_fields,
        "hy2", state.env["HY2_URI"] if state.dual else "",
    )
    if state.dual:
        title = "Hysteria 2 + VLESS REALITY"
        vless = render_node(
            "VLESS REALITY", service_running(XRAY_UNIT), fetch_xray_traffic(),
            [("服务器", state.server_host), ("TCP 端口", state.env["VLESS_PORT"]),
             ("SNI", state.env["VLESS_SNI"]), ("流控", "xtls-rprx-vision")],
            "vless", state.env["VLESS_URI"],
        )
        sub_title = "统一订阅"
        sub_hint = "用 Mihomo 客户端扫描二维码或粘贴订阅链接，可同时导入两个节点。"
        nodes = f'<div class="grid">{hy2}{vless}</div>'
    else:
        title = "Hysteria 2"
        sub_title = "客户端订阅"
        sub_hint = "手机可直接扫描二维码导入订阅。"
        nodes = hy2
    ban_block = render_ban_block(state.dual)
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>
:root { --bg:#0f1419; --card:#1a2332; --line:#34435a; --text:#e8eef7; --muted:#acbbd1; --green:#52e1a4; --red:#ff8d93; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text); font-family:ui-sans-serif,"PingFang SC","Microsoft YaHei",sans-serif; }
.wrap { max-width:940px; margin:0 auto; padding:24px 16px 32px; }
.top { display:flex; justify-content:space-between; align-items:center; margin-bottom:16px; gap:10px; }
.top .dlbtn { white-space:nowrap; }
h1,h2 { margin:0; font-size:22px; font-weight:650; }
h2 { font-size:18px; }
.status { font-size:14px; white-space:nowrap; }
.status::before { content:""; display:inline-block; margin-right:6px; border-radius:50%%; width:8px; height:8px; background:currentColor; }
.ok { color:var(--green); }
.bad { color:var(--red); }
.grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; align-items:start; }
.card { min-width:0; background:var(--card); border:1px solid var(--line); border-radius:14px; padding:20px; }
.subscription { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:24px; align-items:center; margin-bottom:16px; }
.qr { background:white; border-radius:10px; width:100%%; max-width:240px; height:auto; display:block; margin:14px auto 0; }
.subscription .qr { width:180px; margin:0 auto; }
.stats { display:flex; gap:12px; margin-bottom:16px; }
.stat { flex:1; min-width:0; background:#121a26; border-radius:10px; padding:12px; }
.stat b { display:block; font-size:20px; margin-top:4px; overflow-wrap:anywhere; }
.stat span { color:var(--muted); font-size:12px; }
dl { margin:0; }
.row { display:flex; gap:8px; margin-top:12px; font-size:14px; }
dt { width:74px; color:var(--muted); flex-shrink:0; }
dd { margin:0; overflow-wrap:anywhere; }
code { display:block; padding:12px; margin:12px 0; border-radius:8px; background:#121a26; font-size:13px; line-height:1.5; overflow-wrap:anywhere; user-select:all; }
.actions { margin-top:16px; padding-top:14px; border-top:1px solid var(--line); }
.actions button { float:right; margin-left:6px; }
summary { color:var(--green); cursor:pointer; font-size:14px; padding:11px 0; }
details[open] code { clear:both; }
.password { margin-top:6px; }
button,.dlbtn { display:inline-block; background:#243044; color:var(--text); border:1px solid var(--line); border-radius:8px; padding:10px 12px; cursor:pointer; text-decoration:none; font-size:14px; }
button:hover,.dlbtn:hover { border-color:var(--green); color:var(--green); }
.foot { margin:12px 0 0; color:var(--muted); font-size:13px; line-height:1.6; }
.dlbox { margin-top:16px; }
.dl,.iplist { display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }
.ip { background:#121a26; border:1px solid var(--line); border-radius:8px; padding:6px 10px; font-size:13px; font-family:ui-monospace,monospace; }
@media (max-width:720px) {
  .grid,.subscription { grid-template-columns:minmax(0,1fr); gap:14px; }
  .wrap { padding:18px 12px; }
  .card { padding:16px; }
  h1 { font-size:18px; }
  .stat b { font-size:16px; }
  .subscription button { width:100%%; }
}
@media (max-width:375px) { .actions button { float:none; width:100%%; margin:0; } }
</style>
</head>
<body>
<main class="wrap">
  <header class="top">
    <h1>%(title)s</h1>
    <a class="dlbtn" href="/">刷新状态</a>
  </header>
  <section class="card subscription">
    <div>
      <h2>%(sub_title)s</h2>
      <p class="foot">%(sub_hint)s</p>
      <code id="sub">%(sub)s</code>
      <button type="button" data-copy="sub">复制订阅链接</button>
    </div>
    %(qr)s
  </section>
  %(nodes)s
  <details class="password">
    <summary>查看 Hysteria 2 连接密码</summary>
    <code>%(password)s</code>
  </details>
  <p class="foot">流量按服务启动以来的累计值显示。请妥善保管订阅、分享链接及二维码，获得它们的人可以使用你的节点。</p>
  <section class="card dlbox">
    <h2>客户端下载</h2>
    <p class="foot">点击后，服务器会从 GitHub 下载官方最新正式版。首次下载可能需要稍等。</p>
    <div class="dl">
      <a class="dlbtn" href="/clients/windows">Windows 64 位 (Clash Verge)</a>
      <a class="dlbtn" href="/clients/android">安卓 64 位 (ClashMeta)</a>
      <a class="dlbtn" href="/clients/linux">Linux 64 位 deb (Clash Verge)</a>
    </div>
  </section>
  %(ban_block)s
</main>
<script>
document.querySelectorAll("[data-copy]").forEach(function (btn) {
  var label = btn.textContent;
  btn.onclick = function () {
    var text = document.getElementById(btn.dataset.copy).textContent;
    function done(ok) {
      btn.textContent = ok ? "已复制" : "请手动复制";
      setTimeout(function () { btn.textContent = label; }, 1500);
    }
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.cssText = "position:fixed;top:0;left:0;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) {}
      ta.remove();
      done(ok);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { done(true); }).catch(fallback);
    } else {
      fallback();
    }
  };
});
</script>
</body>
</html>
""" % {
        "title": title,
        "sub_title": sub_title,
        "sub_hint": sub_hint,
        "sub": html_escape(state.sub_url()),
        "qr": render_qr(state.sub_url()),
        "nodes": nodes,
        "password": html_escape(state.hy2_password),
        "ban_block": ban_block,
    }


class Handler(BaseHTTPRequestHandler):
    """只处理订阅 yaml 和鉴权后面板,其它路径一律 404"""

    def log_message(self, fmt, *args):
        return

    def send_unauthorized(self):
        self.send_bytes(
            401, "text/plain; charset=utf-8", "auth required",
            {"WWW-Authenticate": 'Basic realm="Hysteria2", charset="UTF-8"'},
        )

    def send_bytes(self, code, content_type, body, extra=None):
        if not isinstance(body, bytes):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_file(self, filepath, filename):
        """把缓存的安装包按附件方式发给浏览器,避免整文件读进内存"""
        size = os.path.getsize(filepath)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", "attachment; filename=%s" % filename)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(256 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        state = STATE
        path = self.path.split("?", 1)[0]
        sub_path = "/%s/h2.yaml" % state.token
        if secrets.compare_digest(path.encode("utf-8"), sub_path.encode("utf-8")):
            try:
                with open(state.yaml_path, "rb") as f:
                    data = f.read()
            except OSError:
                self.send_bytes(404, "text/plain; charset=utf-8", "yaml not found")
                return
            self.send_bytes(
                200,
                "text/yaml; charset=utf-8",
                data,
                {
                    # 不加引号,避免 Clash 把 \"h2.yaml\" 当成订阅名
                    "Content-Disposition": "attachment; filename=h2.yaml",
                    # Clash Verge / Meta 用此头显示订阅名称
                    "profile-title": state.server_host or "Hysteria2",
                },
            )
            return
        if path != "/":
            if path.startswith("/clients/"):
                if not check_basic_auth(self.headers.get("Authorization"), state.password):
                    self.send_unauthorized()
                    return
                kind = path.rsplit("/", 1)[-1]
                if kind not in CLIENT_SPECS:
                    self.send_bytes(404, "text/plain; charset=utf-8", "not found")
                    return
                try:
                    filepath, filename = ensure_client_file(kind, state.cache_dir)
                    self.send_file(filepath, filename)
                except Exception:
                    self.send_bytes(
                        502,
                        "text/plain; charset=utf-8",
                        "从 GitHub 获取安装包失败,请稍后重试",
                    )
                return
            self.send_bytes(404, "text/plain; charset=utf-8", "not found")
            return
        if not check_basic_auth(self.headers.get("Authorization"), state.password):
            self.send_unauthorized()
            return
        self.send_bytes(200, "text/html; charset=utf-8", render_page(state))


class PanelServer(ThreadingHTTPServer):
    """多线程处理请求,避免一次 GitHub 下载卡住整个面板;每次连接前检查证书是否已续期"""

    daemon_threads = True

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(30)
        STATE.reload_cert_if_needed()
        if STATE.ssl_context is not None:
            # 在请求线程第一次读取时握手，避免慢连接阻塞其他订阅请求。
            sock = STATE.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr


class DualStackPanelServer(PanelServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def main():
    global STATE
    STATE = PanelState(load_env(ENV_PATH))
    if STATE.use_tls:
        STATE.reload_cert_if_needed()
        if STATE.ssl_context is None:
            raise SystemExit("USE_TLS=1 但证书文件不可读")
    if STATE.dual and socket.has_dualstack_ipv6():
        server = DualStackPanelServer(("::", STATE.port), Handler)
    else:
        server = PanelServer(("0.0.0.0", STATE.port), Handler)
    print("h2-panel listening on port %s (%s)" % (STATE.port, STATE.public_scheme()))
    server.serve_forever()


if __name__ == "__main__":
    main()
