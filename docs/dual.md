# 同机部署 Hysteria 2 和 VLESS REALITY

[双协议入口](../dual.sh) 在同一台 VPS 运行两个独立的服务。默认订阅优先使用 HY2，健康检查发现 HY2 不可用时，新连接改走 VLESS。已有连接可能需要重新建立。两个服务共用这台 VPS，整机或公网 IP 不可用时两个节点都会受影响。

## 准备

1. 建议使用 Debian 12 或 Ubuntu 22.04 及以上、x86_64 或 ARM64 的 VPS。需要 root、systemd 247 及以上、curl，端口跳跃还需要内核允许 nftables 和 `CAP_NET_ADMIN`。
2. 在 Cloudflare 添加指向 VPS 公网 IPv4 的 A 记录，例如 `node.example.com`。选择 **仅 DNS**。如添加 AAAA，请先确认服务器的 IPv6 路由及入站规则可用。
3. 在 Cloudflare 创建只限这个域名所在区域的 API Token，授予 **区域 DNS 编辑** 和 **区域读取** 权限。仅在服务器终端的隐藏输入提示中粘贴，勿放在命令行、截图或仓库中。
4. 如果服务器已有 HY2、Xray、网站或面板，先用 `ss -lntup` 核对占用。新安装器使用独立目录，不接管已有服务。旧脚本的 TCP 443 伪装站、9999 统计接口、18080 面板会冲突。升级前请备份原配置、证书及订阅，并处理旧服务。两个安装入口不可叠加运行。

按实际选择在云安全组放行以下入站端口。保留你自己的 SSH 端口。

| 用途 | 默认端口 | 说明 |
| --- | --- | --- |
| Hysteria 2 | UDP 20000–20100 | 放行整个范围，或你选择的单个端口 |
| VLESS REALITY + Vision | TCP 443 | 可改成其他空闲 TCP 端口 |
| HTTPS 面板与订阅 | TCP 18080 | 可限制来源，订阅设备也要能访问 |

统计接口只监听 `127.0.0.1:9999` 和 `127.0.0.1:10085`，请勿对外放行。双协议安装器只在 UFW 已启用时添加带 `hy2-vless` 标记的规则。其他防火墙需自行核对。安装器保留系统 DNS 设置和 UFW 的启用状态。

## 安装和设置

在 VPS 的 root 终端执行以下命令。也可以检出此分支，检查脚本内容后在项目根目录运行 `bash dual.sh`。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/uPsld/Hysteria2/feat/hy2-vless/dual.sh)
```

| 安装提示 | 填写示例或默认行为 |
| --- | --- |
| 域名 | `node.example.com`，不带协议和路径 |
| Cloudflare API Token | 粘贴上一步生成的 Token，输入时不回显 |
| HY2 UDP 端口 | `20000-20100` 默认启用跳跃。也可填 `443` 使用固定端口，UDP 与 TCP 可共用同一数字 |
| 跳跃间隔 | 回车选择 30 秒，支持 5 到 86400 秒。单端口跳过此项 |
| HY2 密码 | 回车随机生成，或输入 12 到 128 位可打印 ASCII 字符 |
| VLESS TCP 端口 | 回车使用 `443` |
| REALITY 目标域名 | 默认 `www.microsoft.com`。可换为支持 TLS 1.3 和 HTTP/2、VPS 能直接访问的独立 HTTPS 站点。安装器会检查目标并将其写入 SNI，不能填节点自身 |
| Fail2ban SSH 防护 | 节点安装成功后询问，回车安装，输入 `n` 跳过。默认 10 分钟内登录失败 3 次封禁 10 天，可自行设置次数和封禁秒数 |

安装器校验[固定版本及 SHA-256](../dual_release.py)，生成 UUID、REALITY 密钥对、Short ID、独立面板密码和随机订阅路径。Certbot 通过 Cloudflare DNS 验证申请证书，无需打开 TCP 80。HY2 使用证书和 UDP，不启用额外的 TCP 443 监听。面板仅通过 HTTPS 提供服务。

## 为已安装的双协议服务器补装 Fail2ban

在 VPS 的 root 终端运行下方命令。旧版也能直接使用。脚本会更新管理程序并重启面板，不重启 HY2、VLESS，不需要再次输入域名或 Cloudflare Token。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/uPsld/Hysteria2/feat/hy2-vless/dual.sh) fail2ban
```

脚本只为 SSH 配置防护。已有正常运行的第三方 `sshd` 防护会直接沿用。新规则写入 `/etc/fail2ban/jail.d/hy2-sshd.local`，保留已有的 `jail.local` 和白名单。若检测到未生效的自定义 SSH 规则，脚本会提示检查并停止。使用非标准 SSH 端口时，请核对安装结果显示的端口。当前 SSH 来源会被临时加入白名单，服务重启后失效。

运行 `sudo fail2ban-client status sshd` 查看服务端状态。登录 HTTPS 面板刷新页面后，可查看当前封禁数、累计封禁数和 IP 列表。面板通过本机只读接口查询，不持有 Fail2ban 控制权限。卸载双协议时保留 SSH 防护。

## 导入两个节点

安装成功后，终端会显示面板地址、面板密码和统一订阅链接。在支持 REALITY 和端口跳跃的新版 Mihomo 客户端中导入订阅。已验证 Mihomo v1.19.36。

- **故障转移**是默认选择，优先 HY2，每 60 秒检查可用性。
- **自动选择**每 300 秒测试延迟，容差为 50 毫秒。
- **节点选择**也可手动指定 HY2 或 VLESS。测试地址为 `https://www.gstatic.com/generate_204`。

浏览器访问 `https://node.example.com:18080/`，用户名任意，输入终端给出的**面板密码**。两张节点卡片可查看状态、流量、分享链接和二维码。单节点链接对跳跃间隔的支持取决于客户端，自定义间隔建议使用统一订阅。订阅链接本身包含访问凭据，请妥善保管。

![双协议面板示例，域名、流量及封禁列表均为演示数据](dual-panel.png)

## 维护与卸载

以下命令使用已安装的本地管理程序。状态命令会显示密码和订阅，请勿公开输出。

```bash
sudo /usr/local/lib/hy2-vless/dual.py status
sudo /usr/local/lib/hy2-vless/dual.py restart hy2
sudo /usr/local/lib/hy2-vless/dual.py restart vless
sudo /usr/local/lib/hy2-vless/dual.py restart panel
sudo systemctl list-timers hy2-vless-renew.timer
sudo journalctl -u 'hy2-vless-*' -n 50 --no-pager
```

重新执行安装命令可更新到分支固定的版本，并修改端口、HY2 密码及 REALITY 目标。相同域名下会保留 UUID、密钥、面板密码和订阅链接。更改端口后同步调整安全组并更新客户端订阅。若要变更域名，请先备份，再卸载重装。

- `/etc/hy2-vless/` 保存安装记录、服务配置、`cloudflare.ini` 和客户端 `h2.yaml`，均仅 root 可读。systemd 通过 `LoadCredential` 为每个服务分配需要的文件。
- `/var/lib/hy2-vless/` 保存独立的 Certbot 数据。定时器每天检查两次，成功续期后重启正在运行的 HY2 和面板。VLESS 独立运行。
- 如安装失败，先检查冲突端口、DNS 解析、Token 作用域、REALITY 目标和服务日志。安装器在服务启动或防火墙配置失败时会尝试恢复旧文件和服务。

卸载时需确认。仅清理双协议服务、配置、程序和本安装器标记的 UFW 规则，保留证书目录和系统软件包。另请清理云安全组及不再需要的 Cloudflare Token。

```bash
sudo /usr/local/lib/hy2-vless/dual.py uninstall
```

## 离线测试

在已安装 Python 3 和 PyYAML 的 Linux 环境中运行。测试使用临时目录并模拟系统操作，不需要 root 或真实 Token。

```bash
python3 -B -m unittest discover -s tests -v
```
