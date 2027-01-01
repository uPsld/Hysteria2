"""在临时目录中执行安装脚本，不修改真实 SSH、防火墙或服务。"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STUBS = r'''
apt-get() { echo "apt-get $*" >> calls; }
systemctl() { echo "systemctl $*" >> calls; }
sshd() { echo 'port 2222'; }
fail2ban-client() {
    echo "client $*" >> calls
    case "$*" in
        "status sshd") [[ "$EXISTING" == yes || -f "$jail" ]] ;;
        "-t") [[ "$FAIL_TEST" != yes ]] ;;
        *) return 0 ;;
    esac
}
'''


class Fail2banTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.conf = self.base / "fail2ban"
        self.jail = self.conf / "jail.d/hy2-sshd.local"
        self.jail.parent.mkdir(parents=True)
        (self.conf / "action.d").mkdir()
        (self.conf / "action.d/nftables.conf").touch()
        (self.jail.parent / "defaults-debian.conf").write_text("[sshd]\nenabled = true\n")
        for cmd in ("awk", "paste", "cat", "grep", "mktemp", "mv", "cp", "rm", "touch"):
            (self.base / cmd).symlink_to(shutil.which(cmd))

    def install(self, answers="\n\n", expected=0, **env):
        script = (ROOT / "fail2ban.sh").read_text().replace("(( EUID != 0 ))", "(( 0 ))")
        script = script.replace("config=/etc/fail2ban", "config=./fail2ban")
        result = subprocess.run(
            ["/bin/bash", "-c", STUBS + script], cwd=self.base, text=True, input=answers,
            env=dict(PATH=str(self.base), EXISTING="no", FAIL_TEST="no",
                     SSH_CONNECTION="203.0.113.5 50001 192.0.2.2 2200") | env,
            capture_output=True, timeout=4,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return (self.base / "calls").read_text() if (self.base / "calls").exists() else ""

    def test_default_and_custom(self):
        local = self.conf / "jail.local"
        original = "[DEFAULT]\nignoreip = 127.0.0.1/8 192.0.2.2\n"
        local.write_text(original)
        calls = self.install()
        for line in ("backend = systemd", "banaction = nftables", "port = 2200,2222", "findtime = 600",
                     "maxretry = 3", "bantime = 864000"):
            self.assertIn(line, self.jail.read_text().splitlines())
        self.assertIn("apt-get install -y fail2ban python3-systemd nftables", calls)
        self.assertNotIn("ignoreip", self.jail.read_text())
        self.assertIn("client set sshd addignoreip 203.0.113.5", calls)
        self.assertIn("client reload", calls)
        self.assertIn("systemctl enable --now fail2ban", calls)
        self.install("0\n-1\n5\nnot-a-number\n3600\n", SSH_CONNECTION="")
        self.assertIn("maxretry = 5", self.jail.read_text())
        self.assertIn("bantime = 3600", self.jail.read_text())
        self.assertEqual(local.read_text(), original)

    def test_older_nftables_action(self):
        (self.conf / "action.d/nftables.conf").unlink()
        self.install()
        self.assertIn("banaction = nftables-multiport", self.jail.read_text())

    def test_existing_jail_and_unmanaged_files(self):
        self.assertEqual(self.install("", EXISTING="yes"), "client status sshd\n")
        self.assertFalse(self.jail.exists())
        self.jail.write_text("[sshd]\nport = 2222\n")
        self.install(expected=1)
        self.assertEqual(self.jail.read_text(), "[sshd]\nport = 2222\n")

    def test_bad_configuration_is_reverted(self):
        self.install(FAIL_TEST="yes", expected=1)
        self.assertFalse(self.jail.exists())
        self.install()
        saved = self.jail.read_bytes()
        self.install("6\n30\n", FAIL_TEST="yes", expected=1)
        self.assertEqual(self.jail.read_bytes(), saved)


if __name__ == "__main__":
    unittest.main()
