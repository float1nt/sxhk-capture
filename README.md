# sxhk-capture

SXHK / StreamTrident 独立采集侧代码仓库，包含定制 **Suricata 8.0.4 原生 C/Rust 流量特征提取引擎**、**Docker 容器编排与管理 Agent**、**Redis 队列缓冲基础设施**以及**宿主机生产加固脚本套件**。

---

## 目录结构

```text
sxhk-capture/
├── suricata-src/              # Suricata 8.0.4 定制源码（CIC FlowMeter + TFLab 特征 + JA4/JA3 + Redis 输出）
│   └── src/
│       ├── output-cic-flow.c  # 原生流级特征提取与 TFLab 按需内存模型
│       └── ja4-raw-output.*   # JA4 原始段提取与 QUIC TX 安全遍历
├── collector/                 # 采集侧运行编排、镜像构建、控制 Agent 与宿主加固
│   ├── compose.yaml           # Redis + redis-admin + suricata-cic + suricata-agent 编排
│   ├── config/capture.env     # 采集侧运行参数模板（默认已对齐生产加固口径）
│   ├── suricata/              # suricata-cic 镜像 Dockerfile、entrypoint.sh、默认配置与规则
│   ├── suricata-agent/        # 采集侧过滤规则下发与按需 PCAP 抓包 HTTP Agent
│   ├── host-hardening/        # 动态零硬编码 iptables 防火墙、NIC Ring 4096、只读 Watchdog、sysctl
│   ├── start.sh               # 一键启动采集栈
│   └── check-redis-flow.sh    # Redis 队列消费与流采样检查
├── infra/redis/               # redis-admin 镜像与 Redis 配置
├── deploy/                    # 离线采集侧安装包脚本（package_capture_bundle.sh / start|stop|check|update-capture.sh）
└── scripts/
    └── build-suricata.sh      # 从 suricata-src 编译并产出 collector/suricata/runtime/bin/suricata
```

---

## 核心特性与加固基线

1. **Suricata 8.0.4 引擎稳定性与内存重构**
   - 修复 QUIC 事务遍历缺失 `+1` 导致 worker 线程持流锁自旋、引发 `FM#01` 死锁的严重故障；
   - `tflab` 缓冲区采用按需延迟分配、零堆分配、TLS 握手缓冲提前释放与 `payload_sample` 阶梯增长（256 → 512 → 1024 → 2048B），并具备 memcap 精准降级与下溢保护；
   - Redis 输出启用 `pipelining=yes:32`、`timeout-ms=500`、`list-maxlen=200000`。
2. **Redis 队列与背压保护**
   - 关闭 AOF/RDB 持久化（`--save "" --appendonly no`），设置 `--maxmemory 1gb --maxmemory-policy noeviction`，避免磁盘抖动或静默淘汰。
3. **宿主机生产加固（`collector/host-hardening/`）**
   - **动态零硬编码防火墙**（`streamtrident-capture-fw.sh`）：自动查询 Docker 网桥与子网，在 `INPUT`、`DOCKER-USER` 与 IPv6 `INPUT` 三条独立链封堵 `16379`/`19100` 非白名单访问，不碰 SSH 22 及网卡 IP/路由/MTU；
   - **网卡调优持久化**（`streamtrident-nic-tune.sh`）：`RX Ring → 4096`、关闭 `gro/lro/tso/gso`、`vm.swappiness=1`；
   - **1 分钟只读 Watchdog**（`streamtrident-capture-watchdog.py`）：监测 RSS、单线程死锁（`>=95%`）、`flow.mgr` 停摆、内核丢包与 Redis 堆积，写入 `streamtrident:capture:health` 心跳（TTL 180s）。

---

## 快速构建与部署

### 1. 编译 Suricata 二进制（Linux x86_64）

```bash
./scripts/build-suricata.sh
# 产物位置：collector/suricata/runtime/bin/suricata
```

### 2. 配置并启动采集容器栈

```bash
cp collector/config/capture.env collector/config/capture.local.env
# 按需修改 SURICATA_IFACE、TRIDENT_SURICATA_AGENT_TOKEN 等参数
cd collector
docker compose --env-file config/capture.env up -d --build
```

### 3. 安装宿主机加固（可选，生产强烈建议）

详见 [`collector/host-hardening/README.md`](collector/host-hardening/README.md)。
