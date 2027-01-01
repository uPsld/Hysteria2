"""使用内存中的模拟发行包验证下载流程，无需联网。"""

import hashlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dual_release


class DualReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target = Path(tmp.name)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("xray", b"XRAY")
            archive.writestr("geoip.dat", b"unused")
        self.assets = [b"HY2", buf.getvalue()]
        manifest = {
            arch: [(entry[0], hashlib.sha256(blob).hexdigest())
                   for entry, blob in zip(entries, self.assets)]
            for arch, entries in dual_release._ASSETS.items()
        }

        replacements = patch.dict(dual_release._ASSETS, manifest)
        replacements.start()
        self.addCleanup(replacements.stop)

    def download(self, arch, blobs):
        with patch("platform.machine", return_value=arch):
            with patch("urllib.request.urlopen", side_effect=map(io.BytesIO, blobs)) as fetch:
                dual_release.download_binaries(self.target)
                return [call.args[0] for call in fetch.call_args_list]

    def test_download(self):
        for arch, filenames in (
            ("x86_64", ("hysteria-linux-amd64", "Xray-linux-64.zip")),
            ("aarch64", ("hysteria-linux-arm64", "Xray-linux-arm64-v8a.zip")),
        ):
            with self.subTest(arch=arch):
                urls = self.download(arch, self.assets)
                self.assertEqual(urls, [
                    f"https://github.com/HyNetworks/hysteria/releases/download/app/{dual_release.HY2_VERSION}/{filenames[0]}",
                    f"https://github.com/XTLS/Xray-core/releases/download/{dual_release.XRAY_VERSION}/{filenames[1]}",
                ])
                self.assertEqual({f.name: f.read_bytes() for f in self.target.iterdir()},
                                 {"hysteria": b"HY2", "xray": b"XRAY"})
                self.assertTrue(all(os.access(f, os.X_OK) for f in self.target.iterdir()))

    def test_bad_digest(self):
        for blobs in ([b"bad"], [b"HY2", b"bad"]):
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                self.download("x86_64", blobs)
            self.assertEqual(list(self.target.iterdir()), [])

    def test_unknown_architecture(self):
        with self.assertRaisesRegex(RuntimeError, "unknown"):
            self.download("unknown", [])


if __name__ == "__main__":
    unittest.main()
