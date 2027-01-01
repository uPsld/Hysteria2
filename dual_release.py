"""下载并校验双协议服务使用的 Linux 二进制文件。"""

import hashlib
import platform
import shutil
import tempfile
import urllib.request
import zipfile
from pathlib import Path

HY2_VERSION = "v2.14.1"
XRAY_VERSION = "v26.12.31"

# 升级时同步核对两个官方 GitHub Release 的 assets[].digest。
# Xray 校验整个 ZIP，校验通过后只读取其中的 xray 文件。
_ASSETS = {
    "x86_64": (
        ("hysteria-linux-amd64", "365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"),
        ("Xray-linux-64.zip", "0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd"),
    ),
    "aarch64": (
        ("hysteria-linux-arm64", "01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18"),
        ("Xray-linux-arm64-v8a.zip", "4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03"),
    ),
}


def _download(repo, tag, asset, destination):
    filename, expected = asset
    url = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=60) as source, destination.open("wb") as out:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != expected:
        raise RuntimeError(f"{filename} 的 SHA-256 校验失败，已取消安装")


def download_binaries(directory: Path):
    """将核验过的 hysteria 和 xray 放入调用者提供的临时目录。"""
    arch = platform.machine()
    if arch not in _ASSETS:
        raise RuntimeError(f"暂不支持 {arch}，请使用 x86_64 或 aarch64 的 Linux 系统")
    hy2, xray = _ASSETS[arch]
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        stage = Path(tmp)
        _download("HyNetworks/hysteria", f"app/{HY2_VERSION}", hy2, stage / "hysteria")
        _download("XTLS/Xray-core", XRAY_VERSION, xray, stage / "xray.zip")
        with zipfile.ZipFile(stage / "xray.zip") as archive:
            with archive.open("xray") as source, (stage / "xray").open("wb") as out:
                shutil.copyfileobj(source, out)
        for name in ("hysteria", "xray"):
            (stage / name).chmod(0o755)
            (stage / name).replace(directory / name)
