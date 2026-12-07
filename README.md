# 本机系统监控面板

基于 **FastAPI + psutil + scapy + WebSocket + TailwindCSS + Chart.js** 的本机监控面板。服务默认监听 `0.0.0.0:8000`，同一局域网的电脑或手机可以直接在浏览器中查看实时数据。

> 完整安装、页面操作、审计权限、API、常见问题见 **[使用说明.md](使用说明.md)**。
<img width="1911" height="984" alt="image" src="https://github.com/user-attachments/assets/6bcdfba0-16fa-4155-a423-1ac1deb8561a" />

本次迭代新增：

- **网卡信息面板**：自动过滤 `lo` 回环网卡，展示网卡名、IPv4、MAC、链路状态、实时上下行、累计上下行、流量占比。
- **单网卡流量曲线**：下拉框选择单张网卡，绘制上传 / 下载双曲线；默认 1 秒采样，保留最近 2 分钟。
- **全局流量汇总**：网络总吞吐 KPI 增加累计上传 / 下载；每张网卡显示实时与累计占比。
- **五元组流量审计**：TCP / UDP 五元组、包数、字节数、PID / 进程名；本机进程流量与代理转发流量分类；支持过滤、最大条数、清空、开关。
- **代理转发识别**：识别本机作为代理服务器时的“客户端 → 本机监听端口 → 目标外网”流量，标记【代理转发】。
- **代理在线人数**：顶部 KPI 按客户端 IP 去重统计在线人数，外部客户端与本机连接分开统计；断开自动清理。
- **访问站点识别**：基于 DNS 查询 / 响应与 TLS ClientHello SNI，识别访问域名并映射为中文站点名（百度 / 哔哩哔哩 / 油管等）；识别失败标记“未知站点”。
- **正在访问**：自动展示最近 60 秒有流量的站点图标，出现自动新增、消失自动移除，无需人工维护图标列表。
- **App / 站点时长统计**：按站点累计活跃时长，环形图展示；浏览器本地保存，刷新不丢失。
- **站点流量 Top 8**：按站点累计字节数排序，横向进度条展示；同样本地保存。
- **阈值扩展**：新增网卡超速阈值；网卡断连 / 超速会显示黄色或红色告警状态。

> 流量审计**只读取五元组、包长、DNS 域名与 TLS SNI 明文头**，不解密 HTTPS、不解析、不保存加密内容。

## 功能

- 机器基础配置：主机名、操作系统、CPU 型号、物理/逻辑核心数、总内存、总磁盘容量、网卡列表与 MAC
- CPU：总使用率、每个逻辑核心使用率、CPU 频率、温度（系统支持时）
- 内存：已用/总量、占用率、可用内存、Swap
- 磁盘：每个分区的已用、剩余、使用率
- 网络：每张网卡实时上传/下载速率、累计流量、IPv4/IPv6、MAC、链路状态；图表支持切换全部网卡或单张网卡
- 网卡信息面板：自动过滤 `lo`，实时速率、累计字节、实时/累计占比条、断开/超速状态
- 流量审计：TCP/UDP 五元组、进程、客户端、监听端口、目标地址、访问站点、流量大小、包数；表格固定行高、按首次出现顺序追加，手动滚轮查看，不再每秒重排
- 流量检索与筛选：输入框实时模糊搜索 IP / 端口 / 站点 / 进程 / PID / 协议；流量类型、站点名下拉筛选；暂停 / 继续表格刷新；最大条数可配置
- 站点标签：识别成功的站点用绿色圆角方框，未知站点用灰色方框；鼠标悬浮显示原始域名。代理转发类型使用橙色方框
- 代理在线人数：顶部 KPI 显示外部在线人数与本机连接数，断开自动清理
- 正在访问：根据最近 60 秒活跃 flow 自动增减站点图标，无需手工维护
- App / 站点时长统计：环形图展示各站点累计活跃时长，浏览器本地保存
- 站点流量 Top 8：按站点累计字节数排序，浏览器本地保存，可一键重置
- 站点识别：DNS / TLS SNI 识别域名，`site_map.json` 可配置中文别名，未知域名显示“未知站点”
- 进程：全机 CPU 占比 TOP 5（进程名、PID、CPU 占比）
- 深色/日间两套主题，右上角一键切换，首次访问自动跟随系统偏好，刷新不闪烁
- 低占用：主指标默认每 1 秒推送、进程 TOP5 每 5 秒刷新；抓包审计默认关闭
- 深色卡片式仪表盘，Chart.js 实时折线图，WebSocket 推送，无轮询、无页面刷新
- 绿色/黄色/红色状态色块，CPU、内存、网卡超速阈值可在页面中调整，并保存到浏览器 `localStorage`
- 响应式布局，电脑端优先，手机端可正常浏览

## 文件

```text
system-monitor/
├── app.py            # 后端 + 内嵌前端；负责 FastAPI、WebSocket、页面整合
├── net_monitor.py    # 新增：网卡枚举 + 实时速率 / 累计流量采样（可独立 import）
├── traffic_audit.py  # 新增：scapy 五元组抓包、进程映射、代理转发识别（可独立 import）
├── static/           # 新增：离线前端资源
│   ├── tailwind.js
│   └── chart.umd.js
├── site_map.json     # 站点别名配置（可自行追加）
├── requirements.txt  # Python 依赖
├── README.md
└── 使用说明.md       # 完整使用手册
```

`net_monitor.py` 与 `traffic_audit.py` 不依赖 `app.py`，可以在其他项目中直接复用：

```python
from net_monitor import NetworkSampler
from traffic_audit import TrafficAuditEngine

sampler = NetworkSampler()
sampler.warm_up()
# 1 秒后
print(sampler.sample())

audit = TrafficAuditEngine()
audit.start()          # 需要 root / Npcap
print(audit.snapshot())
audit.stop()
```

## 安装与启动

```bash
cd system-monitor

# 建议使用虚拟环境
python -m venv .venv

# Linux / macOS
source .venv/bin/activate
# Windows
# .venv\Scripts\activate

pip install -r requirements.txt
python app.py
```

浏览器打开：

- 本机：<http://127.0.0.1:8000>
- 局域网：`http://<本机局域网IP>:8000`

也可以使用 Uvicorn 启动：

```bash
uvicorn app:app --host 0.0.0.0 --port 8000
```

### 依赖说明

```text
fastapi
uvicorn[standard]
psutil
scapy
```

- `psutil` 负责 CPU、内存、磁盘、网卡计数器、socket 表。
- `scapy` 只用于流量审计抓包；**不安装 scapy 时，监控面板仍能正常运行**，只是审计开关会显示“不可用”。
- 不安装 `scapy` 的启动方式不变，页面其他功能不受影响。

单独补装 scapy：

```bash
pip install "scapy>=2.5,<3.0"
```

### 离线 / 内网安装

如果目标 Linux 机器不能访问外网，可在一台同架构、同 Python 版本的联网机器上下载 wheel：

```bash
pip download -r requirements.txt -d wheels
```

把 `wheels/` 拷到目标机器后：

```bash
pip install --no-index --find-links=wheels -r requirements.txt
```

Linux 系统包（Debian / Ubuntu 示例）：

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip libcap2-bin libpcap0.8
```

`libpcap0.8` 用于 BPF 过滤器；即使没有它，scapy 也能回退为无过滤器抓包（CPU 略高）。`libcap2-bin` 提供 `setcap` 命令。

## 流量审计：权限、网卡与 BPF

### Linux（推荐生产环境）

抓包需要 `root` 或 `CAP_NET_RAW` / `CAP_NET_ADMIN`：

```bash
# 方式一：临时以 root 运行
sudo .venv/bin/python app.py

# 方式二：只给当前解释器授权（授权范围较大，谨慎使用）
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f .venv/bin/python)"

# 方式三：systemd 服务
# AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
```

不带权限时，页面会明确提示“需要 root / CAP_NET_RAW”，不会影响服务其余功能。

### Windows

- 安装 [Npcap](https://npcap.com/)（安装时勾选 **WinPcap API-compatible Mode**）。
- 以**管理员身份**运行 Python / 终端。
- 否则抓包开关会返回启动失败，页面展示原始错误。

### macOS

- 需要 `sudo` 运行，或给终端授予网络访问权限。
- 部分版本可能需要安装 libpcap 依赖。

### 选择抓包网卡

- 页面审计区的下拉框可以选择“全部网卡”或单张网卡。
- 代理场景通常需要同时看到 `lo`（客户端 → 本机代理）和物理网卡（代理 → 外网），因此审计下拉框会包含回环网卡；网卡信息面板与单网卡曲线则按需求过滤 `lo`。
- 抓包开启了 BPF 过滤器：`(ip or ip6) and (tcp or udp)`。如果系统缺少 libpcap，会自动回退为无过滤器（仍会在 Python 回调里跳过非 TCP/UDP），此时 CPU 会略高。

## 流量审计：识别逻辑

1. 使用 `scapy.AsyncSniffer(store=False)` 抓包，不在内存保存原始包。
2. 每个包只提取：源 IP、源端口、目的 IP、目的端口、协议、包长。
3. 相同五元组在短时间内合并为一条 flow，累加包数与字节数；前端按 flow id 做 upsert，不会每秒重复刷屏。
4. 后台每 2 秒刷新一次 socket 表：
   - `LISTEN` 的 TCP 端口、绑定的 UDP 端口 → PID / 进程名；
   - 进程的远端连接 → 目标地址；
   - 没有权限或进程已退出 → 标记“未知进程”。
5. 代理识别：
   - 进程名命中 `clash / mihomo / v2ray / xray / sing-box / shadowsocks / trojan / hysteria / mitmproxy / privoxy / squid / gost / tun2socks / redsocks / docker-proxy ...`；
   - 或监听端口命中常见代理端口（1080、7890、7891、8080、10808、10809 等）；
   - 命中后，入站连接标记【代理转发】，并尽量关联出站目标与客户端 IP。
6. 站点识别：
   - 解析 UDP / TCP 53 端口的 DNS 查询与响应，记录客户端访问的域名和 A/AAAA 解析结果；
   - 解析常见 TLS 端口（443、8443 等）的 ClientHello `server_name` 扩展，只读取 SNI 明文头；
   - 通过 `site_map.json` 把域名映射为中文站点名，支持子域名后缀匹配，例如 `www.baidu.com → 百度`；
   - 无法识别的域名显示“未知站点”，**不解密 HTTPS、不读取加密内容**；
   - 优先使用 flow 自身的 SNI；没有 SNI 时才用 DNS 结果反查 IP。CDN 共享 IP 场景可能存在误判；
   - DoH / DoT / QUIC（HTTP/3）/ ECH 场景下 DNS 或 SNI 不可见，会显示“未知站点”。
7. 代理在线人数：
   - 每 2 秒读取 socket 表，找出连接到本机代理监听端口的 ESTABLISHED 连接；
   - 按客户端 IP 去重统计在线人数，记录连接数、监听端口、代理进程；
   - socket 表中消失后自动清理；抓包回调对 TCP FIN/RST 也会立即移除；
   - 外部客户端与本机 `127.0.0.1` / 本机 IP 连接分开统计。
   - 同一 NAT 出口 IP 后面的多个用户会被算作一个客户端，可结合 KPI 中的本机数量判断。
8. 正在访问 / 时长 / 流量 Top：
   - “正在访问”取最近 60 秒内有更新的 flow，按站点去重；站点出现即新增图标，60 秒无流量自动移除；
   - 图标按站点名 / 域名关键词匹配，未命中时用名称首字生成，不需要手工维护图标；
   - 时长按快照间隔累计站点活跃秒数，单次最多累加 5 秒，避免切后台后一次性暴涨；
   - 流量按 flow 字节增量累计，同一 flow 不会重复计数；
   - 统计写入浏览器 `localStorage`，刷新页面不丢失；“重置统计”会建立新基线并清空累计值。
9. 实现是**启发式**的：不依赖 eBPF / conntrack，无法保证 100% 还原每个客户端与目标的对应关系。无法关联时会显示“待关联”，并归入本机进程流量。对准确性要求高的场景建议使用 eBPF、Cilium、Suricata 或专业 NDR。
10. 非 root / 权限不足时，`psutil.net_connections()` 可能只返回 `pid=None`，此时进程列会显示“未知进程”，代理识别和在线人数统计也会退化。抓包权限与 PID 读取权限是两件事，生产环境建议以具备 `CAP_NET_RAW` 和 `/proc` 读取权限的专用用户运行。

### 可调环境变量

```bash
# 抓包网卡（不设置则抓全部网卡）
MONITOR_CAPTURE_IFACE=eth0

# 前端最多展示多少条 flow（50~5000）
MONITOR_AUDIT_MAX_LOGS=500

# 后端最多保留多少条活跃 flow
MONITOR_AUDIT_MAX_FLOWS=5000

# WebSocket 每次快照回看最近多少秒内更新的 flow
MONITOR_AUDIT_WINDOW=4

# 自定义代理进程名特征 / 代理端口（逗号分隔）
MONITOR_PROXY_NAME_HINTS=myproxy,myagent
MONITOR_PROXY_PORTS=10080,10081

# 可选：把“有 TCP 监听 + 有出站连接”的进程也当作代理（默认关闭，避免误报）
MONITOR_AUDIT_GENERIC_FORWARDER=1

# 网卡超速告警阈值（MB/s，0 表示交给前端阈值判断）
MONITOR_NIC_SPEED_ALERT_MBPS=0

# 站点别名配置文件（默认项目目录下 site_map.json）
MONITOR_SITE_MAP=/path/to/site_map.json

# 域名缓存有效期（秒）
MONITOR_SITE_TTL=300

# 域名缓存最大条数
MONITOR_SITE_CACHE_MAX=10000
```

### 站点别名配置

编辑项目根目录的 `site_map.json`，运行中会自动检测文件变化（最多 2 秒生效）：

```json
{
  "baidu.com": "百度",
  "bilibili.com": "哔哩哔哩",
  "youtube.com": "油管",
  "github.com": "GitHub"
}
```

- 键是域名后缀，`www.baidu.com`、`map.baidu.com` 都会匹配 `baidu.com`；
- 也可以写完整子域名做精确覆盖；
- 越长的后缀优先匹配；
- 未知域名统一显示“未知站点”。

手动重载：

```bash
curl -X POST http://127.0.0.1:8000/api/audit/reload-sites
```

### 检索、筛选与暂停

流量表格上方新增工具条，全部在前端完成，不增加后端压力：

- **搜索框**：输入即过滤，不需要回车。支持客户端 IP、目标 IP、端口、站点名（如“哔哩哔哩”“油管”）、进程名、PID、`TCP` / `UDP`、`本机进程` / `代理转发` 等字段；
- 多个关键词用空格分隔，需要同时命中（例如 `clash 443`）；
- **类型下拉**：全部类型 / 本机进程流量 / 代理转发流量；
- **站点下拉**：自动加载 `site_map.json` 中的全部站点名，以及当前已抓到的站点；
- **重置筛选**：一键清空搜索框并恢复全部类型、全部站点；
- **暂停刷新**：冻结表格内容与滚动位置，方便静态查看；暂停期间新流量会临时缓存，点击“继续刷新”后合并展示；
- 右上角“最大条数”仍控制前端保留上限，超出后自动淘汰最旧的记录；
- 表格右上角 `命中数 / 保留总数` 实时显示筛选结果数量。

筛选只影响页面展示，**不会停止后端抓包，也不会改变 WebSocket 推送数据**。

工具条采用固定高度单行布局：左侧筛选条件、右侧搜索框与操作按钮各自固定宽度，窗口变窄时工具条内部横向滚动而不是换行；表格区域固定高度（表头固定、内容区 372px），空数据、加载中、有数据三种状态高度一致，刷新页面不会出现先空白后撑开的跳动。

### 正在访问 / 时长 / 流量 Top

这三个面板位于「网卡信息面板」右侧的空白区域，从上到下依次为“正在访问”、下方左右两栏“App / 站点时长统计”和“站点流量 Top 8”；在线人数仍保留在顶部 KPI 中：

- **正在访问**：从最近 60 秒有更新的 flow 中按站点去重，自动生成站点图标；站点不再活跃后自动消失，不需要手工维护图标列表；
- 图标按站点名 / 域名关键词匹配（内置哔哩哔哩、油管、百度、Steam、GitHub、抖音、微信、淘宝等常见站点），未命中时用名称首字 + 颜色生成；
- **App / 站点时长统计**：环形图展示各站点累计活跃时长，点击图例可隐藏对应站点；
- **站点流量 Top 8**：按站点累计字节数排序，横向进度条显示相对占比；
- 时长与流量累计值保存在浏览器 `localStorage`（键名 `system-monitor-site-stats-v1`），**刷新页面不会丢失**；
- “重置统计”会清空本地累计值，并以当前活跃 flow 为新基线，不会把旧流量立即加回来；
- 统计数据只累计审计开启期间的数据，停止抓包后保留历史，不再增长。

> “活跃 URL”类需求暂时不做：项目只解析 DNS 域名与 TLS SNI，**不解密 HTTPS**，因此拿不到完整 URL 路径，只展示站点 / 域名维度。

### 审计控制接口

数据仍通过原有 WebSocket 通道推送，以下接口只用于开关和配置：

```text
GET  /api/audit/status
POST /api/audit/start?iface=eth0&max_logs=500
POST /api/audit/stop
POST /api/audit/clear
POST /api/audit/config?max_logs=500&max_flows=5000&window=4
POST /api/audit/reload-sites
```

启动失败不会返回 500，而是返回 `running=false` 和可读的 `error`，前端直接展示。

## WebSocket 数据字段

原有 `/ws` 通道不变，每次快照新增 `traffic_audit`，并扩展 `network`：

```json
{
  "timestamp": "2026-12-07T08:33:47+08:00",
  "network": {
    "interfaces": [
      {
        "name": "eth0",
        "ipv4": ["192.168.1.10"],
        "mac": "AA:BB:CC:DD:EE:FF",
        "is_up": true,
        "is_loopback": false,
        "upload_speed": 12345.6,
        "download_speed": 67890.1,
        "bytes_sent": 123456789,
        "bytes_recv": 987654321,
        "upload_share": 12.3,
        "download_share": 45.6,
        "traffic_share": 33.3,
        "is_counted": true
      }
    ],
    "total_upload_speed": 12345.6,
    "total_download_speed": 67890.1,
    "total_bytes_sent": 123456789,
    "total_bytes_recv": 987654321,
    "physical_count": 2,
    "down_count": 0,
    "alerts": []
  },
  "traffic_audit": {
    "available": true,
    "enabled": true,
    "running": true,
    "error": "",
    "iface": "",
    "generation": 1,
    "max_logs": 500,
    "max_flows": 5000,
    "window": 4.0,
    "stats": {
      "total_packets": 21193,
      "total_bytes": 10800000,
      "flow_count": 3745,
      "recent_flow_count": 500,
      "dropped_flows": 0,
      "uptime": 120.5,
      "online_clients": 2
    },
    "flows": [
      {
        "id": "TCP|192.168.1.50|5555|192.168.1.10|7890",
        "category": "proxy",
        "direction": "in",
        "proto": "TCP",
        "src_ip": "192.168.1.50",
        "src_port": 5555,
        "dst_ip": "192.168.1.10",
        "dst_port": 7890,
        "process": "clash",
        "pid": 1234,
        "client_ip": "192.168.1.50",
        "client_port": 5555,
        "client_scope": "external",
        "listen_port": 7890,
        "target_ip": "1.1.1.1",
        "target_port": 443,
        "domain": "www.youtube.com",
        "site": "油管",
        "site_source": "sni",
        "packets": 20,
        "bytes": 3000,
        "first_seen": 1796600000.1,
        "last_seen": 1796600002.3,
        "age": 2.2
      }
    ],
    "online_clients": {
      "count": 2,
      "local_count": 1,
      "total_count": 3,
      "updated_at": 1796600002.3,
      "clients": [
        {
          "client_ip": "192.168.1.50",
          "scope": "external",
          "first_seen": 1796599500.0,
          "last_seen": 1796600002.3,
          "duration": 502.3,
          "connections": 3,
          "listen_ports": [7890, 7891],
          "processes": ["clash"],
          "protocols": ["TCP"]
        }
      ]
    },
    "site_map": {
      "path": "/opt/system-monitor/site_map.json",
      "entries": 35,
      "sites": ["百度", "哔哩哔哩", "油管", "GitHub"]
    }
  }
}
```

前端按 `flows[].id` 做 upsert：同一个五元组只更新行，不重复追加；`generation` 变化时（重新开启 / 清空）会清空前端历史。`online_clients` 每次快照都是当前在线列表，断开后自动消失。`site_map.sites` 是去重后的站点显示名，仅用于填充前端“站点快速筛选”下拉框。

## 阈值与状态色

- 默认 CPU 红色阈值：`85%`
- 默认内存红色阈值：`90%`
- 默认网卡超速阈值：`12.5 MB/s`（约 100 Mbps）
- CPU / 内存黄色预警阈值为红色阈值减 15 个百分点
- 网卡：链路断开显示红色“断开”；达到超速阈值显示红色“超速”；达到阈值 80% 显示黄色“偏快”
- 页面右上角「阈值设置」可以修改，配置保存在当前浏览器 `localStorage`（键名 `system-monitor-thresholds`）

磁盘使用率固定按 `80%` 黄色、`90%` 红色显示；CPU 温度按 `70°C` 黄色、`85°C` 红色显示。

## 昼夜模式

- 页面右上角的「夜间 / 日间」按钮可在深色与浅色主题之间切换。
- 首次访问且没有手动选择时，自动跟随操作系统的浅色/深色偏好。
- 手动切换后会保存到浏览器 `localStorage`（键名 `system-monitor-theme`），下次打开沿用该选择；清除浏览器站点数据后恢复跟随系统。
- 主题切换会同步更新页面背景、卡片、状态色、阈值输入框以及 Chart.js 的坐标轴、网格、图例和 Tooltip 配色。
- 主题在页面首屏渲染前应用，刷新页面不会出现黑白闪烁。

## 性能与资源占用

- 主快照默认每 **1 秒**推送一次；进程 TOP5 每 5 秒刷新。
- 图表保留最近 **120 个采样点**，即约 2 分钟。
- 流量审计默认关闭；开启后使用 `store=False`，只累加五元组字典，不保存原始包。
- 默认最多 5000 条活跃 flow，空闲 120 秒自动清理；超过上限淘汰最旧 flow。
- `psutil.net_connections()` 每 2 秒刷新一次，只在审计运行期间执行。
- 高流量机器（例如千兆持续跑满、数十万 PPS）建议：
  - 指定单张抓包网卡；
  - 降低 `MONITOR_AUDIT_MAX_FLOWS`；
  - 使用 `MONITOR_AUDIT_WINDOW=2` 减少前端数据量；
  - 如仍吃 CPU，建议改用 eBPF / ntopng / Suricata 等专用方案。

调整主采样频率（单位秒，最小 `0.5`）：

```powershell
# PowerShell
$env:MONITOR_SAMPLE_INTERVAL="1"
$env:MONITOR_PROCESS_INTERVAL="5"
python app.py
```

```bash
# Linux / macOS
MONITOR_SAMPLE_INTERVAL=1 MONITOR_PROCESS_INTERVAL=5 python app.py
```

- 默认 `1` / `5`，曲线时间跨度为 2 分钟。
- 想进一步省资源：可设为 `2`～`5` / `10`，页面上的采样间隔与曲线时长会自动更新。
- 流量审计开关独立于主采样频率，关闭时不会抓包。

## 平台差异与权限说明

### Windows

- `psutil` 通常无法读取 CPU 温度，页面会显示“不可用”，这是预期行为，不影响其他监控项。
- 首次启动时 Windows 防火墙可能弹窗，请允许“专用网络”访问；否则局域网设备打不开页面。
- 流量审计需要 Npcap + 管理员权限。
- 部分系统进程的 CPU 时间、socket PID 可能因权限不足被跳过；如需完整信息，可在管理员终端中运行。
- 网卡协商速率、虚拟网卡（Hyper-V、VMware、VPN 等）的显示取决于驱动和系统接口。
- 如需手动放行端口（管理员 PowerShell）：

```powershell
New-NetFirewallRule -DisplayName "System Monitor 8000" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow -Profile Private
```

### Linux

- CPU 温度依赖 `psutil.sensors_temperatures()`，常见来源是 `coretemp`、`k10temp` 等内核驱动。读取不到时会自动跳过。
- 某些传感器可能需要 root 权限或额外的内核模块；不建议为了温度而长期以 root 运行 Web 服务。
- 进程信息受 `/proc` 权限限制，其他用户的进程可能只能看到部分信息；流量审计的 PID 映射同理。
- 抓包权限见上文「流量审计：权限、网卡与 BPF」。
- 防火墙示例：

```bash
sudo ufw allow 8000/tcp
```

### macOS

- 温度传感器支持取决于硬件与 psutil 版本，读取失败会自动显示“不可用”。
- 流量审计需要 root，首次运行如出现网络权限提示，请允许 Python 接受传入连接。

## 使用注意与合规

- 服务**没有登录认证**，只适合可信内网自用。不要将 8000 端口直接映射到公网，不要在不可信网络中开放。
- 流量审计**只记录五元组与字节数**，不读取、不保存、不解密应用层内容，不解析 HTTPS。请仅在自有设备或获得明确授权的网络中使用。
- 页面优先加载 `static/tailwind.js` 与 `static/chart.umd.js`，内网 / 断网环境也能正常显示；如果本地文件缺失，会自动回退到 CDN。若要完全离线部署，请把 `static/` 目录一起拷贝。 
- 前端只在 WebSocket 断线时自动重连，不调用 HTTP 接口轮询数据。`/api/snapshot` 仅用于调试。
- 网速与进程 CPU 占用使用两次采样差值计算；服务启动后的第一帧可能接近 0，属于正常现象。
- 进程 CPU 百分比按整机逻辑核心数归一化（0~100%），与 Windows 任务管理器的“占整机”口径接近；单核跑满时显示约 `100 / 核心数`。
- 如果修改了 `net_monitor.py` 或 `traffic_audit.py`，`app.py` 会在下次启动时自动使用新代码；当前进程需要重启才能生效。

## 许可证

本项目基于 [MIT License](LICENSE) 开源，可自由使用、修改、分发与商用，请保留版权与许可声明。
