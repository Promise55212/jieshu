# WG-NAT 在线迁移和恢复

在 Debian/Ubuntu 上使用仓库同一个已验收提交中的脚本。以下假设接口名为 `wg-exit` 和 `wg-nat`。管理组件需要 Python 3.8 或更新版本及 systemd。旧版独立脚本仍可用原格式运行。启用自动恢复需要先安装本页的组件。

## 新安装与现有接口接管

1. 常规安装和升级使用 [README 的单行命令](../README.md#wg-nat)。`nat.sh init` 和 `vpswg.sh` 自动安装配套助手。已有部署保留原 WireGuard 密钥、地址、策略路由参数、端口及防火墙。
2. **新部署**从 VPS 复制程序打印的 NAT 添加命令，按提示输入 Peer 名称和 VPS 域名或 IPv4。再将 NAT 打印的整行回填命令复制回 VPS。首次回填自动配置分配的地址、启动并接管接口。自定义 VPS 目标端口时，VPS 安装器的输出会带上该端口。
3. **现有 NAT**在拿到配置备份后先运行 `jieshu-wg migrate wg-exit exit --observe`，核对实际 Peer 与接口。确认后去掉 `--observe`。现场存在废弃 Peer 时，用 `--drop NAME` 明确退役，可重复指定。在线接管保留当前接口、监听 socket 及健康 Peer。升级同版本的 `nat.sh` 后执行 `bash nat.sh init` 刷新出口防火墙助手。对未接管的旧配置直接运行旧 `init` 仍可能重启接口。
4. **现有 VPS**在安装助手后运行同版本 `bash vpswg.sh` 更新 guard、预检和健康检查并接管。如确需避免首次更新旧 guard 时重启 WG，可先在安排的窗口用 `jieshu-wg migrate wg-nat vps --observe` 核对并去掉 `--observe` 接管，马上运行 `vpswg.sh` 更新 guard。对于已接管接口，重复执行默认参数的 `vpswg.sh` 保留 live 接口。部署同版本的 `vless.sh` 与 `natjichang.sh` 以刷新共享隧道检查和已有 unit 使用的 helper。
5. 检查 `jieshu-wg status IFACE`、`systemctl status jieshu-wg-reconcile@IFACE.timer`，在 VPS 上通过 `WG_EXPECTED_EXIT_IP=出口IPv4 wg_nat_healthcheck.sh` 复核。对已有临时节点安排逐个正常重启，使新 launcher 为各节点加载带 mark 的 DoH 配置。持久节点配置、UUID、链接、到期时间、计数、限速和 IP 槽位继续使用原数据。

旧 `wg-quick` 配置名、接口和私钥保持原位。接管后，`/etc/wireguard/IFACE.jieshu/state.json` 是 Peer 的生效来源，旧 `*-peers.d` 和 `legacy.conf` 是接管证据。对已接管实例使用新的管理脚本，保留本机文件权限。状态、运行配置和快照可能含密钥。只备份到受限位置，日志使用 `jieshu-wg status` 等脱敏入口。服务重载走同一协调器。

## 行为与运维

- 每接口一个 timer。接口缺失时在启用状态下有限速恢复。Peer 解析、注册和端点验证按公钥隔离。NSS 解析没有候选会报 `endpoint_unresolved`。新解析的地址只有在旧握手不可用时才尝试，成功认证后才写入有时限的缓存。DNS 记录只接收可用公网 IPv4，固定 IPv4 可显式指定私网地址。例行故障探测不会重整接口。
- 有意停用时先执行 `jieshu-wg maintenance IFACE on`，再按维护步骤停止接口。恢复后执行 `jieshu-wg maintenance IFACE off` 交由 timer 收敛。或使用 systemd disable/mask 停止自动重建。已管理接口的地址、策略路由和监听端口变更需要协调维护。
- 默认 NAT 主动发起，VPS 随认证报文学习 NAT 的 UDP 端口。配置固定 NAT UDP 入站并验证可达后，可使用 VPS 安装器打印的主动连接命令。NAT 将实际公开地址和监听端口自动放入回填命令；有上游映射或指定域名时使用脚本打印的另一条命令，在提示中输入公开 Endpoint。供应商入站策略、出口来源和业务影响按部署另行验收。
- IPv4 mark 走专用表，接口丢失时表保留 `prohibit`，OUTPUT 拒绝同 mark 从非 WG 接口离开。项目 NAT 节点的标记 IPv6 出站被拒绝。VLESS 业务域名的 DoH 经同一 mark，使用内置的两个 IPv4 HTTPS 解析器，没有系统 DNS 回退。探测脚本的控制面解析继续走 VPS 管理网络。若现有 NAT 节点使用定制的 Xray DNS，先审核其迁移并保留配置副本。
- Shared tunnel 健康每轮按策略 tuple 查询一次。无健康隧道时不重复拉起同组监听器。仍按节点累计恢复失败，第三次失败开始持久 72 小时宽限。健康复验清零，到期及原开机门禁通过后继续使用原强制清理路径。

## 遗留 Peer 与回滚

先确认退役 Peer 的公钥和 `/32`，核对正常 Peer 与 WAN。已接管时使用 `nat.sh del NAME` 在线退役，接管时可使用 `--drop NAME`。确认目标公钥从 WireGuard 运行态及生效清单中消失，旧探测实例已经停用，再从 hosts 精确删除临时行。保留健康节点的真实代理请求作为验收依据。

启用前备份同一时点的 WireGuard 配置、unit、Peer 文件及节点状态。必要时 `jieshu-wg legacy-config IFACE` 会在受限目录生成仅含当前登记 Peer 的 `rollback.conf`。导出文件使用固定或曾认证确认且未过期的数值端点。无候选的 Peer 保留公钥和 AllowedIPs，需人工确认端点才能主动拨号。

回滚时先启用维护开关，停用协调 timer，保留 fail-closed。将管理状态和 `30-jieshu-peers.conf` 移到限权归档，安装经过验证的回滚配置和上一版 helper/unit，执行 `daemon-reload`，必要时在窗口内重建 WireGuard 接口。迁回旧 NAT 脚本时先核对新的 Peer 目录只含当前授权 Peer，避免旧归档把退役 Peer 重新导入。验证出口、节点身份和限额状态后再恢复流量。旧数据快照用于核对，持续写入的流量和配额需保留最新状态。

生产的上游故障、峰值性能和固定 UDP 入站能力需要按主机验收。测试范围和当前结果见 [实施进度](../tests/WG_NAT_RECOVERY_PROGRESS.md)。
