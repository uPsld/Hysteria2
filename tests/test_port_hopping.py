"""离线验证两种安装脚本和卸载脚本。运行 python3 tests/test_port_hopping.py。"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# 用临时目录代替系统目录，记录 UFW 命令，不执行任何网络或系统操作。
STUBS = r'''
curl() { if [[ "$*" == *ifconfig.me* ]]; then echo 192.0.2.1; fi; }
ufw() {
    echo "$*" >> ufw.log
    if [[ "$1" == status ]]; then echo "Status: active"; fi
}
systemctl() { [[ "$1" != list-unit-files ]]; }
'''


class PortHoppingTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.config = self.base / "etc/hysteria"
        self.config.mkdir(parents=True)
        (self.config / "self-signed.crt").touch()
        for cmd in ("cat", "grep", "head", "sed", "seq"):
            (self.base / cmd).symlink_to(shutil.which(cmd))
        for cmd in ("apt", "bash", "chattr", "chmod", "chown", "find", "mkdir", "nft", "openssl", "rm"):
            (self.base / cmd).symlink_to(shutil.which("true"))

    def script(self, name, answers):
        source = (ROOT / name).read_text().replace("$EUID", "0")
        for prefix in ("/etc/", "/usr/local/", "/var/lib/"):
            source = source.replace(prefix, "." + prefix)
        (self.base / "ufw.log").write_text("")
        result = subprocess.run(
            ["/bin/bash", "-c", STUBS + source], cwd=self.base,
            env={"PATH": str(self.base)}, input=answers, text=True,
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return (self.base / "ufw.log").read_text().splitlines()

    def test_install_and_uninstall(self):
        for name, prefix in (("h2.sh", ""), ("h2_domain.sh", "example.org\ntoken\n")):
            for entry in ("", "8443", "20000-20100", "65534-65535"):
                with self.subTest(script=name, port=entry):
                    invalid = "0\n65536\n20-20\n20-10\n1-65536\n1-2-3\nabc\n"
                    rules = self.script(name, prefix + invalid + entry + "\ntest-pass\nn\n\n")
                    port = entry or "443"
                    server = (self.config / "config.yaml").read_text().splitlines()
                    panel = (self.config / "panel.env").read_text().splitlines()
                    client = (self.config / "h2.yaml").read_text().splitlines()
                    self.assertIn("listen: :" + port, server)
                    self.assertIn("SERVER_PORT=" + port, panel)
                    self.assertIn("    port: " + port.split("-")[0], client)
                    if "-" in port:
                        self.assertIn('    ports: "' + port + '"', client)
                        self.assertIn("    hop-interval: 30", client)
                        rule = port.replace("-", ":") + "/udp"
                        self.assertEqual([r for r in rules if ":" in r], ["allow " + rule])
                    else:
                        rule = port
                        self.assertFalse(any("ports:" in r or "hop-interval:" in r for r in client))
                    self.assertIn("allow " + rule, rules)
                    delete = "--force delete allow " + rule
                    self.assertNotIn(delete, self.script("uninstall.sh", "y\nn\nn\n"))
                    self.assertIn(delete, self.script("uninstall.sh", "y\ny\nn\n"))


if __name__ == "__main__":
    unittest.main()
