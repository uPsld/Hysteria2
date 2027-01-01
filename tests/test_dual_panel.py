"""离线检查面板。使用内存中的 HTTP 请求，不监听端口或连接外部服务。"""

import base64
import importlib.util
import io
import json
import os
import ssl
import unittest
from pathlib import Path
from unittest.mock import Mock, call, mock_open, patch


spec = importlib.util.spec_from_file_location("panel", Path(__file__).resolve().parents[1] / "h2-panel.py")
panel = importlib.util.module_from_spec(spec)
with patch.dict(os.environ, PANEL_ENV="/config/dual.env"):
    spec.loader.exec_module(panel)

LEGACY = dict(PANEL_PASSWORD="管理:密码", SERVER_HOST="example.org",
              SERVER_PORT="20000-20100", SUB_TOKEN="test-token")
DUAL = dict(LEGACY, USE_TLS="1", CERT_FILE="/sample.crt", KEY_FILE="/sample.key", HY2_HOP_INTERVAL="15",
            HY2_PASSWORD="</script><script>bad()</script>", HY2_URI="hysteria2://pass@host:443?a=b&c=d",
            VLESS_URI="vless://id@host:8443?security=reality&sni=www.example.org",
            VLESS_PORT="8443", VLESS_SNI="www.example.org")


def request(path, password=None, method="GET"):
    headers = ""
    if password is not None:
        auth = base64.b64encode(("user:" + password).encode()).decode()
        headers = "Authorization: Basic " + auth + "\r\n"
    sock = Mock()
    sock.makefile.return_value = io.BytesIO(f"{method} {path} HTTP/1.0\r\n{headers}\r\n".encode())
    panel.Handler(sock, ("127.0.0.1", 12345), Mock())
    response = b"".join(c.args[0] for c in sock.sendall.call_args_list)
    return response.decode().split("\r\n\r\n", 1)


class PanelTest(unittest.TestCase):
    def setUp(self):
        self.state = panel.PanelState(DUAL)
        self.enter_patch(panel, "STATE", self.state)

    def enter_patch(self, obj, attr, *args, **kwargs):
        patcher = patch.object(obj, attr, *args, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_tls_required_and_reload(self):
        self.assertEqual(panel.ENV_PATH, "/config/dual.env")
        for field in ("USE_TLS", "HY2_PASSWORD", "PANEL_PASSWORD", "SUB_TOKEN"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                panel.PanelState(dict(DUAL, **{field: ""}))
        self.enter_patch(panel, "load_env", return_value=dict(DUAL, CERT_FILE=""))
        self.enter_patch(panel, "PanelServer", side_effect=AssertionError("禁止降级到 HTTP"))
        with self.assertRaises(SystemExit):
            panel.main()
        self.enter_patch(panel.os, "stat", return_value=Mock(st_mtime_ns=10))
        ctx = self.enter_patch(panel.ssl, "SSLContext").return_value
        ctx.load_cert_chain.side_effect = [ssl.SSLError("key mismatch"), None]
        old = self.state.ssl_context = Mock()
        self.state.reload_cert_if_needed()
        self.assertIs(self.state.ssl_context, old)
        self.state.reload_cert_if_needed()
        self.assertIs(self.state.ssl_context, ctx)

    def test_auth_and_subscription(self):
        self.enter_patch(panel, "render_page", side_effect=AssertionError("未授权"))
        for path, pw in (("/", None), ("/", DUAL["HY2_PASSWORD"]), ("/clients/windows", "")):
            head, body = request(path, pw)
            self.assertIn("401", head)
            self.assertEqual(body, "auth required")
        self.assertFalse(panel.check_basic_auth("Basic ####", "pw"))
        self.assertFalse(panel.check_basic_auth("Basic dTo=", ""))
        with patch("builtins.open", mock_open(read_data=b"yaml")) as read_yaml:
            self.assertIn("404", request("/wrong/h2.yaml")[0])
            read_yaml.assert_not_called()
            head, body = request("/test-token/h2.yaml")
            self.assertIn("200 OK", head)
            self.assertIn("no-store", head)
            self.assertEqual(body, "yaml")
            self.assertEqual(request("/test-token/h2.yaml", method="HEAD")[1], "")

    def test_dual_page(self):
        units = self.enter_patch(panel, "service_running", side_effect=[True, False, True])
        self.enter_patch(panel, "read_ssh_status", return_value=(
            b"|- Currently banned: 2\n|- Total banned: 12\n`- Banned IP list: 192.0.2.1 2001:db8::abcd\n"
        ))
        hy2 = self.enter_patch(panel, "fetch_traffic", return_value=(1048576, 2097152))
        self.enter_patch(panel, "fetch_xray_traffic", return_value=(3145728, 4194304))
        qr = self.enter_patch(panel.subprocess, "check_output", return_value=b"<svg/>")
        head, body = request("/", DUAL["PANEL_PASSWORD"])
        self.assertIn("200 OK", head)
        self.assertEqual(units.call_args_list,
                         [call("hy2-vless-hy2.service"), call("hy2-vless-xray.service"), call("fail2ban")])
        hy2.assert_called_once_with(self.state.traffic_url, DUAL["HY2_PASSWORD"])
        for text in ("运行中", "已停止", "1.00 MiB", "2.00 MiB", "3.00 MiB", "4.00 MiB",
                     "20000-20100", "15 秒", "8443", "www.example.org", "a=b&amp;c=d", "vless://",
                     "https://example.org:18080/test-token/h2.yaml", "&lt;/script&gt;",
                     "SSH 黑名单", "192.0.2.1", "2001:db8::abcd", "累计封禁</span><b>12"):
            self.assertIn(text, body)
        self.assertNotIn(DUAL["PANEL_PASSWORD"], body)
        self.assertNotIn(DUAL["HY2_PASSWORD"], body)
        self.assertEqual(body.count("data-copy="), 3)
        self.assertEqual(body.count("data:image/svg+xml;base64,"), 3)
        self.assertCountEqual([c.kwargs["input"].decode() for c in qr.call_args_list],
                              [DUAL["HY2_URI"], DUAL["VLESS_URI"], self.state.sub_url()])

    def test_readonly_ssh_socket(self):
        self.enter_patch(panel, "service_running", return_value=True)
        self.enter_patch(panel.subprocess, "check_output", side_effect=AssertionError("不访问控制接口"))
        sock = self.enter_patch(panel.socket, "socket").return_value.__enter__.return_value
        stream = sock.makefile.return_value.__enter__.return_value
        stream.read.side_effect = [b"Currently banned: 0\nTotal banned: 3\nBanned IP list:\n",
                                   b"Currently banned: 1\nTotal banned: 3\n", TimeoutError()]
        self.assertIn("当前没有被封禁", panel.render_ban_block(True))
        sock.connect.assert_called_once_with("/run/hy2-vless-sshd.sock")
        sock.sendall.assert_not_called()
        self.assertIn("未取得完整", panel.render_ban_block(True))
        self.assertIn("无法读取", panel.render_ban_block(True))

    def test_hy2_traffic(self):
        urlopen = self.enter_patch(panel.urllib.request, "urlopen",
                                   side_effect=[io.BytesIO(b'{"test":{"tx":12,"rx":34}}'), OSError()])
        self.assertEqual(panel.fetch_traffic(self.state.traffic_url, "密码"), (12, 34))
        self.assertEqual(urlopen.call_args.args[0].get_header("Authorization"), "密码".encode())
        self.assertEqual(panel.fetch_traffic(self.state.traffic_url, "密码"), (None, None))

    def test_xray_traffic(self):
        prefix = "inbound>>>vless>>>traffic>>>"
        data = {"stat": [{"name": prefix + "downlink", "value": "234"},
                         {"name": prefix + "uplink"}]}
        query = self.enter_patch(panel.subprocess, "check_output",
                                 side_effect=[json.dumps(data), b"{}", OSError()])
        self.assertEqual(panel.fetch_xray_traffic(), (0, 234))
        self.assertEqual(query.call_args.args[0], [
            "/usr/local/lib/hy2-vless/xray", "api", "statsquery",
            "--server=127.0.0.1:10085", "-pattern", prefix])
        self.assertEqual(panel.fetch_xray_traffic(), (None, None))
        self.assertEqual(panel.fetch_xray_traffic(), (None, None))

    def test_legacy(self):
        running = self.enter_patch(panel, "service_running", return_value=True)
        traffic = self.enter_patch(panel, "fetch_traffic", return_value=(0, 0))
        self.enter_patch(panel, "render_ban_block", return_value="SSH 黑名单")
        self.enter_patch(panel.subprocess, "check_output", side_effect=FileNotFoundError)
        body = panel.render_page(panel.PanelState(LEGACY))
        running.assert_called_once_with("hysteria-server.service")
        self.assertEqual(traffic.call_args.args[1], LEGACY["PANEL_PASSWORD"])
        self.assertIn("http://example.org:18080/test-token/h2.yaml", body)
        self.assertIn("SSH 黑名单", body)
        self.assertNotIn("VLESS", body)


if __name__ == "__main__":
    unittest.main()
