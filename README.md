# jieshu

在 Debian / Ubuntu 服务器上安装和管理 VLESS Reality、WG-NAT、SOCKS5、流量统计、审计及端口限速。组合安装和日常管理共用中文菜单，独立命令仍可使用。

## 新机安装和管理

**适用范围**　组合安装器面向全新 Debian / Ubuntu 服务器。通过此入口部署后，可继续使用 `jieshu` 补装、管理和更新组件。已验证的旧版 VLESS 与默认 WG-NAT VPS 可走[旧版节点接管入口](docs/jieshu.md#接管旧版独立-vless-和-wg-nat-vps)。其他独立环境请参阅[独立组件文档](docs/cli.md#setup-install)。

首次安装请以 root 登录新服务器，原样执行下面一行。安装器会补齐所需依赖，并为本轮部署固定一个 Git 提交。

~~~bash
( set -e; umask 077; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; if ! command -v curl >/dev/null || ! test -s /etc/ssl/certs/ca-certificates.crt; then apt-get update && apt-get install -y ca-certificates curl; fi; curl --proto '=https' -fsSL --retry 3 https://raw.githubusercontent.com/Promise55212/jieshu/main/jieshu.sh -o "$f"; bash "$f" )
~~~

| 用途 | 在菜单中选择 |
| --- | --- |
| 普通 VLESS | 普通 VLESS。先在 Cloudflare 手工添加指向 VPS 的 A 记录并设为仅 DNS，菜单只询问一次域名。主节点名称为 **VLESS-REALITY-IPv4**。 |
| VLESS 通过 NAT 出口 | VLESS + WG-NAT。将 VPS 输出的一行复制到 NAT，再将 NAT 输出的一行复制回 VPS。新 NAT 会自动初始化，也可以使用此前通过组合安装部署的 NAT 在线添加 Peer。 |
| 独立 NAT 或 SOCKS5 | 选择对应角色，按需添加统计、审计和限速。需要独立网卡或公网端口映射时使用高级选项。 |
| 本安装器部署后的补装、续办或更新 | 选「安装或补装组件」「续办」或「安全更新」。菜单会保留正在执行的计划及其提交。 |

安装之后，运行下面一行打开菜单。菜单按本机组件显示节点创建与模板、节点详情及链接、配额、IP 限制、流量、审计、限速、黑白名单、封禁、删除和 WireGuard 管理。

~~~bash
jieshu
~~~

## 常用快捷命令

| 用途 | 命令 |
| --- | --- |
| 查看组件与待办 | `jieshu status` |
| 继续安装或重显跨机命令 | `jieshu resume` |
| 检查并更新菜单管理的新版组件 | `jieshu update` |
| 查看 VLESS 或 SOCKS5 节点 | `vless_audit.sh` / `socks5 list` |
| 查看今日流量 | `vless_traffic` / `socks5-traffic` |
| 查看 VPS 的 WG 出口 | `wg_nat_healthcheck.sh` |
| 查看 NAT 出口机 Peer 与握手 | `jieshu-wg status wg-exit` |
| 查看限速策略 | `portbw report` |

## 详细说明

- [组合安装、日常管理与续办](docs/jieshu.md)
- [独立组件安装与更新](docs/cli.md#setup-install)
- [节点查询、创建及修改](docs/cli.md#一查询与检查)
- [防火墙、封禁与删除](docs/cli.md#五暂停封禁与删除)
- [故障排查与回退](docs/cli.md#四故障排查)
- [WG-NAT 在线管理、恢复和防泄漏](docs/wg-nat-recovery.md)
