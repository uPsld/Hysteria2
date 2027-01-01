"""在临时目录中验证双协议配置、安装、更新回滚和卸载。"""

import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import call, patch
from urllib.parse import parse_qs, urlsplit

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dual
import dual_config as conf


INPUTS = dict(host="node.example.org", udp="20000-20100", interval=15,
              password="test-$!@#%:&=123", tcp=443, sni="target.example.org")
KEYS = {"public_key": "a" * 43, "private_key": "b" * 43}


class DualConfigTest(unittest.TestCase):
    def test_inputs(self):
        with patch("builtins.input", side_effect=["node.example.org", "", "", "", ""]), \
             patch("getpass.getpass", side_effect=["test-token", ""]):
            args, token = dual.collect(None)
        self.assertEqual(token, "test-token")
        self.assertEqual((args["udp"], args["interval"], args["tcp"]), ("20000-20100", 30, 443))
        self.assertGreater(len(args["password"]), 16)
        for func, bad in [
            (conf.domain, ["localhost", "https://example.org", "127.0.0.1", "x.y/z", "x_.org"]),
            (conf.tcp_port, ["0", "65536", "18080", "9999", "10085", "443-444"]),
            (conf.udp_ports, ["1-0", "0-123", "20-20", "2-1", "1-65536", "1-2-3", "2-"]),
            (conf.hop_interval, ["4", "15s", "-30", "0"]),
        ]:
            for entry in bad:
                with self.subTest(entry=entry), self.assertRaises(ValueError):
                    func(entry)
        self.assertEqual(conf.udp_ports("00008-00009"), "8-9")
        self.assertEqual(conf.udp_ports("65534-65535"), "65534-65535")

    def test_xray_key_format(self):
        for label in ("Public key", "Password (PublicKey)"):
            out = f"PrivateKey: {KEYS['private_key']}\n{label}: {KEYS['public_key']}\nHash32: test"
            with patch("subprocess.check_output", return_value=out):
                self.assertEqual(conf.keypair("xray"), KEYS)
        with patch("subprocess.check_output", return_value="PrivateKey: malformed"):
            with self.assertRaises(ValueError):
                conf.keypair("xray")

    @patch("dual_config.keypair", return_value=KEYS)
    def test_servers_and_clients(self, _):
        cfg = conf.Settings.create("xray", **INPUTS)
        files = cfg.files()
        server = yaml.safe_load(files["hy2.yaml"])
        self.assertEqual(server["listen"], ":20000-20100")
        self.assertNotIn("listenHTTPS", files["hy2.yaml"])
        self.assertEqual(server["trafficStats"]["listen"], "127.0.0.1:9999")
        xray = json.loads(files["xray.json"])
        self.assertEqual(xray["api"]["listen"], "127.0.0.1:10085")
        inbound = xray["inbounds"][0]
        sub = yaml.safe_load(files["h2.yaml"])
        hy, vl = sub["proxies"]
        self.assertEqual(hy["password"], server["auth"]["password"])
        self.assertFalse(hy["skip-cert-verify"])
        self.assertEqual((hy["port"], hy["ports"], hy["hop-interval"]), (20000, cfg.udp, 15))
        self.assertEqual(vl["uuid"], inbound["settings"]["clients"][0]["id"])
        self.assertEqual(vl["flow"], "xtls-rprx-vision")
        self.assertEqual(vl["port"], inbound["port"])
        reality = inbound["streamSettings"]["realitySettings"]
        self.assertEqual(reality["target"], vl["servername"] + ":443")
        self.assertIn(vl["reality-opts"]["short-id"], reality["shortIds"])
        self.assertTrue(vl["reality-opts"]["support-x25519mlkem768"])
        self.assertEqual(vl["reality-opts"]["public-key"], KEYS["public_key"])
        query = parse_qs(urlsplit(cfg.panel()["VLESS_URI"]).query)
        self.assertEqual(query["pbk"], [KEYS["public_key"]])
        self.assertEqual(query["support-x25519mlkem768"], ["true"])
        self.assertIn("%40%23%25", cfg.panel()["HY2_URI"])
        for name in ("h2.yaml", "panel.env"):
            self.assertNotIn(cfg.private_key, files[name])
        self.assertNotIn(cfg.panel_password, files["h2.yaml"])
        select, fallback, auto = sub["proxy-groups"]
        self.assertEqual(select["proxies"][0], fallback["name"])
        self.assertEqual(fallback["proxies"], [hy["name"], vl["name"]])
        self.assertEqual(auto["type"], "url-test")
        units = dual.units(cfg)
        self.assertNotIn("cloudflare.ini", str(units))
        self.assertNotIn("xray.json", units[conf.PANEL])
        self.assertIn("CAP_NET_ADMIN", units[conf.HY2])
        self.assertIn("DynamicUser=yes", units[conf.PANEL])
        self.assertIn(f"SupplementaryGroups={dual.STATUS_GROUP}", units[conf.PANEL])
        self.assertIn(f"SocketGroup={dual.STATUS_GROUP}", units[dual.SSH_SOCKET])
        self.assertIn("SocketMode=0660", units[dual.SSH_SOCKET])
        self.assertIn("ExecStart=/usr/bin/fail2ban-client status sshd\n", units[dual.SSH_QUERY])
        self.assertIn("StandardInput=null", units[dual.SSH_QUERY])
        cfg.udp = "443"
        self.assertNotIn("ports", cfg.subscription()["proxies"][0])
        self.assertNotIn("CAP_NET_ADMIN", dual.units(cfg)[conf.HY2])
        self.assertEqual(dual.rules(cfg), {"443/udp", "443/tcp", "18080/tcp"})

    def test_port_conflict(self):
        for line in ("LISTEN 0 128 0.0.0.0:443 *:*", "UNCONN 0 0 [::]:20060 *:*"):
            with patch("dual.output", side_effect=[line, line] if "443" in line else ["", line]):
                with self.assertRaisesRegex(RuntimeError, "已被占用"):
                    dual.preflight(INPUTS, None)


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        files = dict(ETC=tmp / "etc", LIB=tmp / "bin", DATA=tmp / "data", UNITS=tmp / "units",
                     STATE=tmp / "etc/settings.json", CF=tmp / "etc/cloudflare.ini")
        stack.enter_context(patch.multiple(dual, **files))
        dual.UNITS.mkdir()
        stack.enter_context(redirect_stdout(StringIO()))
        self.collect = stack.enter_context(patch("dual.collect", return_value=(INPUTS, "dns-token")))
        self.run = stack.enter_context(patch("dual.run"))
        self.system = stack.enter_context(patch("subprocess.call", return_value=0))
        self.cert = stack.enter_context(patch("dual.issue_certificate"))
        stack.enter_context(patch("dual.preflight"))
        stack.enter_context(patch("dual.check_services"))
        stack.enter_context(patch("dual_config.keypair", return_value=KEYS))
        stack.enter_context(patch("dual.shutil.which", return_value=None))

        def download(stage):
            for name in ("hysteria", "xray"):
                (stage / name).write_text("test executable")

        stack.enter_context(patch("dual.download_binaries", side_effect=download))

    def test_fail2ban_prompt(self):
        with patch("builtins.input", return_value="n"):
            dual.optional_fail2ban()
        self.system.assert_not_called()
        with patch("builtins.input", side_effect=["?", ""]):
            dual.optional_fail2ban()
        self.system.assert_called_once_with(["bash", str(dual.LIB / "fail2ban.sh")])

    def test_add_fail2ban_to_existing_deployment(self):
        dual.install(None)
        before = {p: p.read_bytes() for p in dual.ETC.iterdir()}
        state = conf.Settings(**json.loads(dual.STATE.read_text()))
        for name in (dual.SSH_SOCKET, dual.SSH_QUERY):
            (dual.UNITS / name).unlink()
        (dual.LIB / "fail2ban.sh").unlink()
        self.run.reset_mock()
        self.cert.reset_mock()
        dual.add_fail2ban(state)
        self.cert.assert_not_called()
        self.assertEqual(before, {p: p.read_bytes() for p in dual.ETC.iterdir()})
        self.assertTrue((dual.UNITS / dual.SSH_SOCKET).is_file())
        self.assertTrue((dual.LIB / "fail2ban.sh").is_file())
        self.run.assert_any_call("bash", dual.SRC / "fail2ban.sh")
        self.run.assert_any_call("systemctl", "restart", conf.PANEL)
        for cmd in self.run.call_args_list:
            self.assertNotIn(conf.HY2, cmd.args)
            self.assertNotIn(conf.XRAY, cmd.args)

    def test_reinstall_then_remove(self):
        dual.install(None)
        state = conf.Settings(**json.loads(dual.STATE.read_text()))
        for f in dual.ETC.iterdir():
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            if f != dual.CF:
                self.assertNotIn("dns-token", f.read_text())
        self.collect.return_value = dict(INPUTS, udp="443"), ""
        dual.install(state)
        updated = conf.Settings(**json.loads(dual.STATE.read_text()))
        self.assertEqual(updated, dual.replace(state, udp="443"))
        self.assertIn("dns-token", dual.CF.read_text())
        with patch("builtins.input", return_value="n"):
            dual.uninstall(updated)
        self.assertTrue(dual.STATE.exists())
        with patch("builtins.input", return_value="y"):
            dual.uninstall(updated)
        self.assertFalse(dual.ETC.exists())
        self.assertFalse(dual.LIB.exists())
        self.assertEqual(list(dual.UNITS.iterdir()), [])

    def test_initial_acme_failure(self):
        self.cert.side_effect = RuntimeError("DNS")
        with self.assertRaisesRegex(RuntimeError, "DNS"):
            dual.install(None)
        self.assertFalse(dual.CF.exists())
        self.assertFalse(dual.LIB.exists())
        self.assertEqual(list(dual.UNITS.iterdir()), [])

    def test_failure_restores_old_install(self):
        dual.install(None)
        before = {p: p.read_bytes() for p in dual.ETC.iterdir()}
        state = conf.Settings(**json.loads(dual.STATE.read_text()))
        self.collect.return_value = dict(INPUTS, tcp=8443), "new-token"
        with patch("dual.firewall", side_effect=RuntimeError("UFW")):
            with self.assertRaisesRegex(RuntimeError, "UFW"):
                dual.install(state)
        self.assertEqual(before, {p: p.read_bytes() for p in dual.ETC.iterdir()})
        self.system.assert_called_with(["systemctl", "start", *dual.START_UNITS])

    def test_firewall_respects_existing_rules(self):
        current = "ufw allow 443/tcp comment 'web'\nufw allow 1000:2000/udp comment 'hy2-vless'"
        with patch("dual.shutil.which", return_value="/usr/sbin/ufw"), \
             patch("dual.output", side_effect=["Status: active", current]):
            dual.firewall({"443/tcp", "8443/tcp"}, {"1000:2000/udp", "18080/tcp"})
        self.assertCountEqual(self.run.call_args_list, [
            call("ufw", "allow", "8443/tcp", "comment", "hy2-vless"),
            call("ufw", "--force", "delete", "allow", "1000:2000/udp", "comment", "hy2-vless")])

    def test_firewall_error_undoes_partial_changes(self):
        self.run.side_effect = [None, subprocess.CalledProcessError(1, "ufw")]
        with patch("dual.shutil.which", return_value="/usr/sbin/ufw"), \
             patch("dual.output", side_effect=["Status: active", ""]):
            with self.assertRaises(subprocess.CalledProcessError):
                dual.firewall({"18080/tcp", "443/tcp"}, set())
        self.system.assert_called_once_with(
            ["ufw", "--force", "delete", "allow", "18080/tcp", "comment", "hy2-vless"])


if __name__ == "__main__":
    unittest.main()
