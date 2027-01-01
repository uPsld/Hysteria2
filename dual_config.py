"""双协议安装的配置和分享链接。只把客户端所需的凭据写入订阅。"""

import json
import re
import secrets
import subprocess
import uuid
from dataclasses import dataclass
from urllib.parse import quote, urlencode

import yaml


PANEL_PORT = 18080
TRAFFIC_PORT = 9999
XRAY_API_PORT = 10085
BIN = "/usr/local/lib/hy2-vless"
CONFIG = "/etc/hy2-vless"
HY2 = "hy2-vless-hy2.service"
XRAY = "hy2-vless-xray.service"
PANEL = "hy2-vless-panel.service"
CHECK_URL = "https://www.gstatic.com/generate_204"


def domain(value):
    name = value.strip().lower().rstrip(".")
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or labels[-1].isdigit() or
            any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels)):
        raise ValueError("请输入完整域名，例如 node.example.com，不含协议、路径或端口")
    return name


def port(value):
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise ValueError("端口必须为 1 到 65535 的整数")
    return int(value)


def udp_ports(value):
    first, separator, last = value.partition("-")
    start = port(first)
    if not separator:
        return str(start)
    end = port(last)
    if start >= end:
        raise ValueError("起始端口须小于结束端口，例如 20000-20100")
    return f"{start}-{end}"


def tcp_port(value):
    number = port(value)
    if number in (PANEL_PORT, TRAFFIC_PORT, XRAY_API_PORT):
        raise ValueError("该 TCP 端口已用于面板或本机流量统计")
    return number


def hop_interval(value):
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 5 <= int(value) <= 86400:
        raise ValueError("跳跃间隔须在 5 到 86400 秒之间")
    return int(value)


def keypair(binary):
    # Xray 新版本把 X25519 公钥标为 Password (PublicKey)。
    output = subprocess.check_output([str(binary), "x25519"], text=True)
    pair = {}
    for line in output.splitlines():
        label, _, key = line.partition(":")
        label = label.lower().replace(" ", "")
        if label == "privatekey":
            pair["private_key"] = key.strip()
        elif label in ("publickey", "password(publickey)", "password"):
            pair["public_key"] = key.strip()
    if len(pair) != 2 or not all(re.fullmatch(r"[A-Za-z0-9_-]{43}", k) for k in pair.values()):
        raise ValueError("未能从 Xray 获取完整的 X25519 密钥对")
    return pair


@dataclass
class Settings:
    host: str
    udp: str
    interval: int
    password: str
    tcp: int
    sni: str
    uuid: str
    short_id: str
    private_key: str
    public_key: str
    panel_password: str
    token: str

    @classmethod
    def create(cls, binary, **inputs):
        return cls(**inputs, **keypair(binary), uuid=str(uuid.uuid4()),
                   short_id=secrets.token_hex(8), panel_password=secrets.token_urlsafe(20),
                   token=secrets.token_urlsafe(32))

    def hy2(self):
        # 只监听 UDP，不启动旧脚本中的 TCP 443 伪装站。
        certs = f"/run/credentials/{HY2}"
        return {
            "listen": ":" + self.udp,
            "tls": {"cert": certs + "/fullchain.pem", "key": certs + "/privkey.pem"},
            "auth": {"type": "password", "password": self.password},
            "obfs": {"type": "salamander", "salamander": {"password": self.password}},
            "trafficStats": {"listen": f"127.0.0.1:{TRAFFIC_PORT}", "secret": self.password},
        }

    def xray(self):
        return {
            "log": {"loglevel": "warning"},
            "api": {"tag": "api", "listen": f"127.0.0.1:{XRAY_API_PORT}",
                    "services": ["StatsService"]},
            "stats": {},
            "policy": {"system": {"statsInboundUplink": True, "statsInboundDownlink": True}},
            "inbounds": [{
                "tag": "vless", "port": self.tcp, "protocol": "vless",
                "settings": {
                    "clients": [{"id": self.uuid, "flow": "xtls-rprx-vision"}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {
                        "target": self.sni + ":443", "serverNames": [self.sni],
                        "privateKey": self.private_key, "shortIds": [self.short_id],
                    },
                },
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        }

    def subscription(self):
        hy = {
            "name": "HY2", "type": "hysteria2", "server": self.host,
            "port": int(self.udp.split("-")[0]), "sni": self.host,
            "password": self.password, "obfs": "salamander", "obfs-password": self.password,
            "skip-cert-verify": False,
        }
        if "-" in self.udp:
            hy.update({"ports": self.udp, "hop-interval": self.interval})
        vless = {
            "name": "VLESS", "type": "vless", "server": self.host, "port": self.tcp,
            "uuid": self.uuid, "network": "tcp", "flow": "xtls-rprx-vision",
            "udp": True, "tls": True, "servername": self.sni, "client-fingerprint": "chrome",
            "reality-opts": {"public-key": self.public_key, "short-id": self.short_id,
                             "support-x25519mlkem768": True},
        }
        return {
            "proxies": [hy, vless],
            "proxy-groups": [
                {"name": "节点选择", "type": "select",
                 "proxies": ["故障转移", "自动选择", "HY2", "VLESS"]},
                {"name": "故障转移", "type": "fallback", "proxies": ["HY2", "VLESS"],
                 "url": CHECK_URL, "interval": 60},
                {"name": "自动选择", "type": "url-test", "proxies": ["HY2", "VLESS"],
                 "url": CHECK_URL, "interval": 300, "tolerance": 50},
            ],
            "rules": ["DOMAIN-SUFFIX,cn,DIRECT", "GEOIP,CN,DIRECT", "MATCH,节点选择"],
        }

    def panel(self):
        certs = f"/run/credentials/{PANEL}"
        hy_args = urlencode({"sni": self.host, "obfs": "salamander",
                             "obfs-password": self.password}, quote_via=quote)
        vless_args = urlencode({
            "type": "tcp", "encryption": "none", "security": "reality", "sni": self.sni,
            "fp": "chrome", "pbk": self.public_key, "sid": self.short_id,
            "flow": "xtls-rprx-vision", "support-x25519mlkem768": "true",
        })
        auth = quote(self.password, safe="")
        return {
            "PANEL_PORT": PANEL_PORT, "PANEL_PASSWORD": self.panel_password,
            "SUB_TOKEN": self.token, "H2_YAML": certs + "/h2.yaml",
            "SERVER_HOST": self.host, "SERVER_PORT": self.udp,
            "HY2_HOP_INTERVAL": self.interval if "-" in self.udp else "",
            "USE_TLS": 1, "CERT_FILE": certs + "/fullchain.pem", "KEY_FILE": certs + "/privkey.pem",
            "TRAFFIC_URL": f"http://127.0.0.1:{TRAFFIC_PORT}/traffic",
            "HY2_PASSWORD": self.password, "VLESS_PORT": self.tcp, "VLESS_SNI": self.sni,
            "HY2_URI": f"hysteria2://{auth}@{self.host}:{self.udp}/?{hy_args}#HY2",
            "VLESS_URI": f"vless://{self.uuid}@{self.host}:{self.tcp}?{vless_args}#VLESS",
        }

    def files(self):
        return {
            "hy2.yaml": yaml.safe_dump(self.hy2(), sort_keys=False),
            "xray.json": json.dumps(self.xray(), indent=2) + "\n",
            "h2.yaml": yaml.safe_dump(self.subscription(), allow_unicode=True, sort_keys=False),
            "panel.env": "".join(f"{key}={value}\n" for key, value in self.panel().items()),
        }
