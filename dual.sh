#!/bin/bash
# 支持在仓库内运行，也支持 bash <(curl -fsSL ...)。
set -euo pipefail
umask 077
if (( EUID != 0 )); then
    echo "请用 root 运行双协议安装器" >&2
    exit 1
fi
if [[ ! -d /run/systemd/system ]] || ! command -v apt-get >/dev/null; then
    echo "需要使用 systemd 的 Debian 或 Ubuntu 服务器" >&2
    exit 1
fi
# 补装时也要拉取新版面板和管理程序，兼容尚未提供 fail2ban 子命令的旧版。
if [[ "${1:-install}" =~ ^(status|restart|uninstall)$ && -f /usr/local/lib/hy2-vless/dual.py ]]; then
    exec /usr/bin/python3 -B /usr/local/lib/hy2-vless/dual.py "$@"
fi
if ! /usr/bin/python3 -c 'import yaml' 2>/dev/null; then
    apt-get update
    apt-get install -y python3 python3-yaml ca-certificates
fi

source_dir=$(dirname -- "${BASH_SOURCE[0]}")
if [[ -f "$source_dir/dual.py" && -f "$source_dir/dual_config.py" ]]; then
    exec /usr/bin/python3 -B "$source_dir/dual.py" "$@"
fi

base=https://raw.githubusercontent.com/uPsld/Hysteria2/feat/hy2-vless
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for file in dual.py dual_config.py dual_release.py h2-panel.py fail2ban.sh; do
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$base/$file" -o "$work/$file"
done
/usr/bin/python3 -B "$work/dual.py" "$@"
