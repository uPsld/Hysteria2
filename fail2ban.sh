#!/bin/bash
# 仅管理本项目的 SSH 防护片段，不覆盖现有 jail.local。
set -euo pipefail

if (( EUID != 0 )); then
    echo "请使用 root 权限安装 Fail2ban" >&2
    exit 1
fi

config=/etc/fail2ban
jail="$config/jail.d/hy2-sshd.local"
marker="# Managed by Hysteria2 fail2ban.sh"

# 已生效的其他 SSH 防护直接沿用，避免覆盖管理员的阈值、端口或白名单。
if [[ ! -f "$jail" ]] && command -v fail2ban-client >/dev/null &&
        fail2ban-client status sshd 2>/dev/null; then
    echo "已启用 SSH 防护，沿用已有的 Fail2ban 配置。"
    exit 0
fi
for file in "$config/jail.local" "$config"/jail.d/*.{conf,local}; do
    [[ -f "$file" ]] || continue
    if [[ "$file" == "$jail" ]]; then
        if [[ -L "$file" ]] || ! grep -Fxq "$marker" "$file"; then
            echo "$file 不是本项目创建的配置，已保留。" >&2
            exit 1
        fi
    elif [[ "$file" != "$config/jail.d/defaults-debian.conf" ]] &&
            grep -Eiq '^[[:space:]]*\[sshd\]' "$file"; then
        echo "检测到已有的 sshd 配置 $file，已保留。请检查 fail2ban-client status sshd。" >&2
        exit 1
    fi
done

read_number() {
    local value
    while true; do
        read -r -p "$1（默认 $2）: " value || return 1
        value=${value:-$2}
        if [[ "$value" =~ ^[1-9][0-9]{0,8}$ ]]; then
            printf '%s' "$value"
            return
        fi
        echo "请输入不超过 9 位的正整数。" >&2
    done
}

echo "Fail2ban 将保护 SSH 登录。默认 10 分钟内失败 3 次，封禁 10 天。"
maxretry=$(read_number "允许的最大失败登录次数" 3)
bantime=$(read_number "封禁时间，单位为秒" 864000)

# 兼容自定义端口和多端口，当前连接的第 4 列是 SSH 服务端端口。
read -r client_ip _ _ session_port <<< "${SSH_CONNECTION:-}"
ports=$(
    {
        printf '%s\n' "$session_port"
        sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' || true
    } | awk '/^[0-9]+$/ && $1 > 0 && $1 <= 65535 && !seen[$1]++' | paste -sd, -
)
ports=${ports:-22}

apt-get update
apt-get install -y fail2ban python3-systemd nftables
# 精简系统可能只有 nft，没有默认封禁动作依赖的 iptables 命令。
banaction=nftables
if [[ ! -f "$config/action.d/nftables.conf" ]]; then
    banaction=nftables-multiport
fi
work=$(mktemp -d "$config/jail.d/.hy2.XXXXXXXX")
restore() {
    local rc=$?
    if (( rc != 0 )) && [[ -f "$work/installed" ]]; then
        if [[ -f "$work/original" ]]; then
            mv -f "$work/original" "$jail"
        else
            rm -f -- "$jail"
        fi
        fail2ban-client reload >/dev/null 2>&1 || true
        echo "SSH 防护未生效，已撤回本次配置变更。请检查 journalctl -u fail2ban。" >&2
    fi
    rm -rf -- "$work"
}
trap restore EXIT
if [[ -f "$jail" ]]; then
    cp -p "$jail" "$work/original"
fi
cat > "$work/new" <<EOF
$marker
[sshd]
enabled = true
backend = systemd
banaction = $banaction
port = $ports
findtime = 600
maxretry = $maxretry
bantime = $bantime
EOF
mv -f "$work/new" "$jail"
touch "$work/installed"
fail2ban-client -t
systemctl enable --now fail2ban
for ((i=0; i<10; i++)); do
    if fail2ban-client ping >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
# 软件包安装时服务可能已启动，需要显式加载新片段。
fail2ban-client reload
if [[ "$client_ip" =~ ^[0-9a-fA-F:.]+$ ]]; then
    # 只对当前会话来源临时放行，不改动已有的 ignoreip。
    fail2ban-client set sshd addignoreip "$client_ip" >/dev/null
fi
fail2ban-client status sshd
echo "Fail2ban 的 SSH 防护已启用，保护端口 $ports。"
