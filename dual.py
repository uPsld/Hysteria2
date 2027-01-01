#!/usr/bin/python3 -B
"""域名模式 HY2 + VLESS 的安装、更新和卸载。"""

import argparse
import fcntl
import getpass
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
from pathlib import Path

from dual_config import (BIN, CONFIG, HY2, PANEL, PANEL_PORT, TRAFFIC_PORT, XRAY,
                         XRAY_API_PORT, Settings, domain, hop_interval, tcp_port, udp_ports)
from dual_release import HY2_VERSION, XRAY_VERSION, download_binaries


SRC = Path(__file__).resolve().parent
LIB = Path(BIN)
ETC = Path(CONFIG)
DATA = Path("/var/lib/hy2-vless")
UNITS = Path("/etc/systemd/system")
STATE = ETC / "settings.json"
CF = ETC / "cloudflare.ini"
TIMER = "hy2-vless-renew.timer"
RENEW = "hy2-vless-renew.service"
SSH_SOCKET = "hy2-vless-sshd.socket"
SSH_QUERY = "hy2-vless-sshd@.service"
STATUS_GROUP = "hy2-vless-status"
SERVICES = {"hy2": HY2, "vless": XRAY, "panel": PANEL}
START_UNITS = (*SERVICES.values(), TIMER, SSH_SOCKET)
SCRIPTS = ("dual.py", "dual_config.py", "dual_release.py", "h2-panel.py", "fail2ban.sh")


def run(*args, **options):
    return subprocess.run(args, check=True, **options)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def ask(label, default, validate):
    while True:
        value = input(f"{label} [{default}]：").strip() or default
        try:
            return validate(value)
        except ValueError as error:
            print(error)


def collect(old):
    host = old.host if old else ask("已解析到本机的域名（如 node.example.com）", "", domain)
    print(f"域名 {host}，请在 Cloudflare 中设为「仅 DNS」。")
    while True:
        token = getpass.getpass("Cloudflare API Token（隐藏输入，已有凭据可回车保留）：").strip()
        if re.fullmatch(r"[A-Za-z0-9_-]+", token) or (not token and old and CF.is_file()):
            break
        print("请输入 Cloudflare API Token，勿填写全局 API Key。")
    udp = ask("HY2 UDP 单端口或跳跃端口段（示例 443 或 20000-20100）",
              old.udp if old else "20000-20100", udp_ports)
    interval = 30
    if "-" in udp:
        interval = ask("每隔多少秒跳跃一次", str(old.interval if old else 30), hop_interval)
    while True:
        hint = "保留原密码" if old else "随机生成"
        password = getpass.getpass(f"HY2 密码（留空{hint}）：")
        password = password or (old.password if old else secrets.token_urlsafe(24))
        if (12 <= len(password) <= 128 and password.isascii() and password.isprintable()
                and password.strip() == password):
            break
        print("请用 12 到 128 位可打印 ASCII 字符，首尾不要留空格。")
    tcp = ask("VLESS TCP 端口", str(old.tcp if old else 443), tcp_port)
    while True:
        sni = ask("REALITY 目标域名（需支持 TLS 1.3 和 HTTP/2）",
                  old.sni if old else "www.microsoft.com", domain)
        if sni != host:
            break
        print("目标不能指回节点自身。")
    return dict(host=host, udp=udp, interval=interval, password=password, tcp=tcp, sni=sni), token


def preflight(inputs, existing):
    """先识别已监听的端口，避免接管用户原有的 HY2、Xray、SSH 或网站。"""
    own = set()
    if existing:
        for name in SERVICES.values():
            pid = output("systemctl", "show", "-p", "MainPID", "--value", name)
            if pid.isdigit() and pid != "0":
                own.add(pid)
    ports = inputs["udp"].split("-")
    for proto, flag in (("TCP", "-ltnp"), ("UDP", "-lunp")):
        for line in output("ss", "-H", flag).splitlines():
            fields = line.split()
            local = int(fields[3].rsplit(":", 1)[-1])
            if proto == "TCP":
                conflict = local in (inputs["tcp"], PANEL_PORT, TRAFFIC_PORT, XRAY_API_PORT)
            else:
                conflict = int(ports[0]) <= local <= int(ports[-1])
            pids = set(re.findall(r"pid=(\d+)", line))
            if conflict and not (pids and pids <= own):
                raise RuntimeError(f"{proto} {local} 已被占用，请先处理冲突。可用 ss -lntup 查看。")
    # REALITY 转发目标必须是独立的 HTTPS 服务，不能指回本机 443。
    name = inputs["sni"]
    def addresses(host):
        return {a[4][0] for a in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}

    if inputs["tcp"] == 443 and addresses(name) & addresses(inputs["host"]):
        raise RuntimeError("REALITY 目标与节点解析到同一地址，请更换目标域名。")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    with socket.create_connection((name, 443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=name) as tls:
            if tls.selected_alpn_protocol() != "h2":
                raise RuntimeError(f"{name} 不支持 HTTP/2，请更换 REALITY 目标域名。")


def certbot_options():
    return (f"--config-dir={DATA}/acme", f"--work-dir={DATA}/work", f"--logs-dir={DATA}/logs")


def issue_certificate(host):
    # 独立 ACME 存储和证书名，不修改服务器上其他 Certbot 站点的续期设置。
    run("/usr/bin/certbot", "certonly", "--non-interactive", "--agree-tos", "--keep-until-expiring",
        "--register-unsafely-without-email", "--dns-cloudflare",
        "--dns-cloudflare-credentials", CF, "--dns-cloudflare-propagation-seconds", "60",
        "--cert-name", host, "-d", host, *certbot_options())
    live = DATA / "acme/live" / host
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(live / "fullchain.pem", live / "privkey.pem")


def units(cfg):
    """systemd 按服务分配只读凭据，面板不持有 Cloudflare Token 或 REALITY 私钥。"""
    live = DATA / "acme/live" / cfg.host
    certs = f"LoadCredential=fullchain.pem:{live}/fullchain.pem\nLoadCredential=privkey.pem:{live}/privkey.pem"
    caps = "CAP_NET_BIND_SERVICE"
    if "-" in cfg.udp:
        caps += " CAP_NET_ADMIN"

    def service(title, command, options):
        return f"""[Unit]
Description={title}
Wants=network-online.target
After=network-online.target

[Service]
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
UMask=0077
{options}
ExecStart={command}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
"""

    return {
        HY2: service("Hysteria 2 UDP", f"{LIB}/hysteria server --disable-update-check -c /run/credentials/{HY2}/hy2.yaml",
                     f"""LoadCredential=hy2.yaml:{ETC}/hy2.yaml
{certs}
AmbientCapabilities={caps}
CapabilityBoundingSet={caps}"""),
        XRAY: service("VLESS REALITY", f"{LIB}/xray run -c /run/credentials/{XRAY}/xray.json",
                      f"""LoadCredential=xray.json:{ETC}/xray.json
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE"""),
        PANEL: service("HY2 and VLESS HTTPS panel", f"/usr/bin/python3 -B {LIB}/h2-panel.py",
                       f"""LoadCredential=panel.env:{ETC}/panel.env
LoadCredential=h2.yaml:{ETC}/h2.yaml
{certs}
Environment=PANEL_ENV=/run/credentials/{PANEL}/panel.env
CacheDirectory=hy2-vless-panel
SupplementaryGroups={STATUS_GROUP}
CapabilityBoundingSet="""),
        # 面板只能读取固定命令的输出，不授予 Fail2ban 控制接口的访问权限。
        SSH_SOCKET: f"""[Unit]
Description=Read-only SSH ban status for the HTTPS panel

[Socket]
ListenStream=/run/hy2-vless-sshd.sock
SocketGroup={STATUS_GROUP}
SocketMode=0660
Accept=yes
RemoveOnStop=yes
MaxConnections=4

[Install]
WantedBy=sockets.target
""",
        SSH_QUERY: """[Unit]
Description=Read SSH jail status for the HTTPS panel
ConditionPathExists=/usr/bin/fail2ban-client

[Service]
ExecStart=/usr/bin/fail2ban-client status sshd
StandardInput=null
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=5s
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX
""",
        RENEW: f"""[Unit]
Description=Renew HY2 and panel certificate
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/certbot renew --quiet {' '.join(certbot_options())} --cert-name {cfg.host} --deploy-hook "systemctl try-restart {HY2} {PANEL}"
""",
        TIMER: """[Unit]
Description=Check HY2 certificate twice daily

[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=45m
Persistent=true

[Install]
WantedBy=timers.target
""",
    }


def rules(cfg):
    return {cfg.udp.replace("-", ":") + "/udp", f"{cfg.tcp}/tcp", f"{PANEL_PORT}/tcp"}


def firewall(add, remove):
    # 不启用原本关闭的防火墙，且只删除带有本项目标记的规则。
    if not shutil.which("ufw"):
        print("未安装 UFW，请按下方提示检查本机防火墙。")
        return
    if "Status: active" not in output("ufw", "status"):
        print("UFW 未启用，保持原状。")
        add = set()
    current = output("ufw", "show", "added").replace("'", "").splitlines()
    with ExitStack() as undo:
        for rule in sorted(add | remove):
            allow = ["allow", rule, "comment", "hy2-vless"]
            delete = ["ufw", "--force", "delete", *allow]
            if rule in add:
                if any(line.startswith(f"ufw allow {rule} ") or line == f"ufw allow {rule}"
                       for line in current):
                    continue
                run("ufw", *allow)
                undo.callback(subprocess.call, delete)
            elif f"ufw allow {rule} comment hy2-vless" in current:
                run(*delete)
                undo.callback(subprocess.call, ["ufw", *allow])
        undo.pop_all()


@contextmanager
def replacing(path, data, mode=0o600):
    """同目录原子替换，后续步骤失败时恢复原文件。"""
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        tmp = Path(directory)
        new, backup = tmp / "new", tmp / "old"
        if isinstance(data, Path):
            shutil.copyfile(data, new)
        else:
            new.write_text(data)
        new.chmod(mode)
        if path.exists():
            os.link(path, backup)
        new.replace(path)
        try:
            yield
        except BaseException:
            if backup.exists():
                backup.replace(path)
            else:
                path.unlink(missing_ok=True)
            raise


def status(cfg):
    for name, unit in SERVICES.items():
        active = subprocess.call(["systemctl", "is-active", "--quiet", unit]) == 0
        print(f"{name:6} {'运行中' if active else '未运行'}  {unit}")
    url = f"https://{cfg.host}:{PANEL_PORT}/"
    print(f"服务器及云安全组请放行 UDP {cfg.udp}、TCP {cfg.tcp} 和 TCP {PANEL_PORT}")
    print(f"HTTPS 面板  {url}")
    print(f"面板密码（用户名任意）  {cfg.panel_password}")
    print(f"Mihomo 订阅  {url}{cfg.token}/h2.yaml")
    print(f"客户端配置  {ETC}/h2.yaml")


def check_services(cfg):
    # Type=simple 可能已返回 active 但仍未完成绑定或加载证书。
    for _ in range(20):
        try:
            with socket.create_connection(("127.0.0.1", TRAFFIC_PORT), 1):
                pass
            with socket.create_connection(("127.0.0.1", XRAY_API_PORT), 1):
                pass
            with socket.create_connection(("127.0.0.1", cfg.tcp), 1):
                pass
            with socket.create_connection(("127.0.0.1", PANEL_PORT), 1) as sock:
                with ssl.create_default_context().wrap_socket(sock, server_hostname=cfg.host):
                    pass
            for unit in START_UNITS:
                run("systemctl", "is-active", "--quiet", unit)
            return
        except OSError:
            time.sleep(1)
    raise RuntimeError("双协议服务未就绪。请用 journalctl -u 'hy2-vless-*' -n 50 查看日志。")


def install(old):
    if not old and (ETC.exists() and any(ETC.iterdir()) or LIB.exists()
                    or any((UNITS / name).exists() for name in (*START_UNITS, RENEW, SSH_QUERY))):
        raise RuntimeError("已有同名目录或服务且缺少安装记录，未覆盖。请检查 /etc/hy2-vless。")
    inputs, token = collect(old)
    preflight(inputs, old)
    active = [name for name in START_UNITS if old and
              subprocess.call(["systemctl", "is-active", "--quiet", name]) == 0]
    enable = [name for name in START_UNITS if not old or
              subprocess.call(["systemctl", "is-enabled", "--quiet", name]) != 0]
    print(f"将安装 Hysteria {HY2_VERSION} 和 Xray {XRAY_VERSION}，正在核验官方发行包。")
    if not LIB.parent.exists():
        LIB.parent.mkdir(parents=True)
        LIB.parent.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=LIB.parent) as tmp:
        stage = Path(tmp)
        download_binaries(stage)
        cfg = replace(old, **inputs) if old else Settings.create(stage / "xray", **inputs)
        files = cfg.files()
        test_config = stage / "xray.json"
        test_config.write_text(files["xray.json"])
        run(stage / "xray", "run", "-test", "-c", test_config)
        for directory in (DATA, ETC):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        LIB.mkdir(parents=True, exist_ok=True)
        LIB.chmod(0o755)
        changed = False
        try:
            with ExitStack() as transaction:
                def write(path, data, mode=0o600):
                    transaction.enter_context(replacing(path, data, mode))

                if token:
                    write(CF, f"dns_cloudflare_api_token = {token}\n")
                issue_certificate(cfg.host)
                run("groupadd", "--system", "--force", STATUS_GROUP)
                for name in ("hysteria", "xray"):
                    write(LIB / name, stage / name, 0o755)
                for name in SCRIPTS:
                    write(LIB / name, SRC / name, 0o755 if name == "dual.py" else 0o644)
                for name, text in files.items():
                    write(ETC / name, text)
                write(STATE, json.dumps(asdict(cfg)) + "\n")
                for name, text in units(cfg).items():
                    write(UNITS / name, text, 0o644)
                changed = True
                try:
                    run("systemctl", "daemon-reload")
                    run("systemctl", "restart", *START_UNITS)
                    check_services(cfg)
                    if enable:
                        run("systemctl", "enable", *enable)
                    firewall(rules(cfg), rules(old) - rules(cfg) if old else set())
                except BaseException:
                    subprocess.call(["systemctl", "stop", *START_UNITS])
                    if enable:
                        subprocess.call(["systemctl", "disable", *enable])
                    raise
        except BaseException:
            if changed:
                subprocess.call(["systemctl", "daemon-reload"])
                if active:
                    subprocess.call(["systemctl", "start", *active])
            if not old:
                LIB.rmdir()
            raise
    status(cfg)


def optional_fail2ban():
    """SSH 防护独立安装，失败时保留已经运行的两个节点。"""
    while True:
        choice = input("是否安装 Fail2ban 防止 SSH 暴力破解？[Y/n] ").strip().lower()
        if choice in ("n", "no"):
            return
        if choice in ("", "y", "yes"):
            break
        print("请输入 y 或 n。")
    if subprocess.call(["bash", str(LIB / "fail2ban.sh")]) != 0:
        print(f"Fail2ban 未配置成功，双协议服务已保留。可执行 {LIB}/dual.py fail2ban 重试。", file=sys.stderr)


def add_fail2ban(cfg):
    """旧版本补装时仅更新管理程序和面板，不重新申请证书或重启节点。"""
    run("bash", SRC / "fail2ban.sh")
    run("groupadd", "--system", "--force", STATUS_GROUP)
    panel_units = units(cfg)
    was_enabled = subprocess.call(["systemctl", "is-enabled", "--quiet", SSH_SOCKET]) == 0
    try:
        with ExitStack() as changes:
            for name in SCRIPTS:
                if SRC != LIB:
                    mode = 0o755 if name == "dual.py" else 0o644
                    changes.enter_context(replacing(LIB / name, SRC / name, mode))
            for name in (PANEL, SSH_QUERY, SSH_SOCKET):
                changes.enter_context(replacing(UNITS / name, panel_units[name], 0o644))
            run("systemctl", "daemon-reload")
            run("systemctl", "enable", "--now", SSH_SOCKET)
            run("systemctl", "restart", PANEL)
    except BaseException:
        if not was_enabled:
            subprocess.call(["systemctl", "disable", "--now", SSH_SOCKET])
        subprocess.call(["systemctl", "daemon-reload"])
        subprocess.call(["systemctl", "restart", PANEL])
        raise
    print("SSH 防护已启用。刷新 HTTPS 面板即可查看封禁列表。")


def uninstall(cfg):
    if input("卸载双协议服务、订阅、凭据和本项目添加的防火墙规则？[y/N] ").lower() != "y":
        return
    run("systemctl", "disable", "--now", *START_UNITS)
    run("systemctl", "stop", RENEW)
    firewall(set(), rules(cfg))
    for name in units(cfg):
        (UNITS / name).unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    for name in (*cfg.files(), CF.name, STATE.name):
        (ETC / name).unlink(missing_ok=True)
    for name in (*SCRIPTS, "hysteria", "xray"):
        (LIB / name).unlink(missing_ok=True)
    for directory in (ETC, LIB):
        if not any(directory.iterdir()):
            directory.rmdir()
    print(f"已卸载，保留 Fail2ban 防护和 {DATA} 中的证书。请同步清理云安全组。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="install",
                        choices=("install", "fail2ban", "status", "restart", "uninstall"))
    parser.add_argument("service", nargs="?", choices=tuple(SERVICES))
    args = parser.parse_args()
    if (args.action == "restart") != bool(args.service):
        parser.error("仅 restart 需要指定 hy2、vless 或 panel")
    if os.geteuid() != 0:
        raise RuntimeError("请使用 root 权限")
    os.umask(0o077)
    os.environ["LC_ALL"] = "C.UTF-8"
    with open("/run/hy2-vless.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = Settings(**json.loads(STATE.read_text())) if STATE.is_file() else None
        if args.action == "install":
            if int(output("systemctl", "--version").split()[1]) < 247:
                raise RuntimeError("双协议模式需要 systemd 247 或更新版本")
            run("apt-get", "update")
            run("apt-get", "install", "-y", "ca-certificates", "certbot",
                "python3-certbot-dns-cloudflare", "nftables", "qrencode", "iproute2")
            install(old)
            optional_fail2ban()
        elif not old:
            raise RuntimeError("未检测到双协议安装记录")
        elif args.action == "fail2ban":
            add_fail2ban(old)
        elif args.action == "status":
            status(old)
        elif args.action == "restart":
            run("systemctl", "restart", SERVICES[args.service])
        elif args.action == "uninstall":
            uninstall(old)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError, RuntimeError) as error:
        sys.exit(f"执行失败：{error}")
    except (EOFError, KeyboardInterrupt):
        sys.exit("操作已取消")
