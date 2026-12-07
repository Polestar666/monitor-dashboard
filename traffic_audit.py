#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TCP / UDP 五元组流量审计模块
============================

功能
----
1. 使用 scapy 抓取本机进出的 TCP / UDP 包，只读取五元组：
   源 IP、源端口、目的 IP、目的端口、协议，以及包长 / 包数。
   **不解密 HTTPS，不读取、不保存、不解析任何应用层内容。**
2. 通过 psutil 的 socket 表把“本地端口”映射到 PID / 进程名；
   没有权限或找不到映射时标记为“未知进程”。
3. 识别本机作为代理服务器时的转发流量：
   * 客户端连接本机代理监听端口（入站）；
   * 本机代理进程再连接目标外网地址（出站）；
   通过“监听端口 + 代理进程特征 + 出站连接”做启发式关联，
   打上【代理转发】标签，并尽量填上客户端 IP、监听端口、目标地址。
4. 短时间内的重复五元组会合并为同一条 flow，前端按 flow id 做 upsert，
   不会每秒重复刷屏；flow 空闲超时后自动清理，限制最大内存占用。
5. 抓包默认关闭，由前端 / API 显式开启，避免平时占用 CPU。
6. 站点识别：解析 DNS 查询 / 响应和 TLS ClientHello 的 SNI，
   映射为可配置的站点别名（site_map.json）；识别失败显示“未知站点”。
   **只读取 DNS 域名和 SNI 明文头，不解密 HTTPS，不解析加密内容。**
7. 代理在线客户端：通过 socket 表统计连接本机代理监听端口的独立客户端 IP，
   记录接入时间，断开后自动清理；外部客户端与本机回环连接分开统计。

权限要求（重要）
----------------
* Linux：抓包需要 root 或 CAP_NET_RAW / CAP_NET_ADMIN。
    - 临时：sudo .venv/bin/python app.py
    - 或给解释器授权（范围较大，谨慎）：
      sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f .venv/bin/python)
    - systemd 可用：AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
* Windows：需要安装 Npcap（勾选 WinPcap API 兼容模式），
  并以管理员身份运行；否则只能看到“启动失败”。
* macOS：需要 root，且可能需要给终端授予网络权限。

性能说明
--------
* 使用 scapy AsyncSniffer(store=False)，不在内存中保存原始包；
* 只做五元组字典累加；DNS / SNI 解析只针对 53 端口和常见 TLS 端口；
* 默认最多保留 5000 条活跃 flow，超过后淘汰最旧的；
* 空闲 flow 默认 120 秒清理，避免长期运行内存上涨；
* 域名缓存、TLS 半包缓存、客户端会话都有上限和过期清理；
* BPF 过滤器优先只抓 TCP/UDP；如果系统缺少 libpcap，会回退为无过滤器
  （仍会在回调里跳过非 TCP/UDP 包），此时 CPU 开销会略高。

单独使用示例
------------
    from traffic_audit import TrafficAuditEngine
    import time

    audit = TrafficAuditEngine(max_logs=500)
    print(audit.start())         # 需要 root / Npcap
    time.sleep(5)
    print(audit.snapshot())
    audit.stop()
"""

from __future__ import annotations

import collections
import json
import os
import socket
import threading
import time
import traceback
from typing import Any

import psutil

# scapy 是可选依赖：没安装时 app.py 仍能正常启动，只是审计功能不可用。
try:
    from scapy.all import AsyncSniffer, DNS, IP, IPv6, TCP, UDP  # type: ignore

    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR = ""
except Exception as _scapy_exc:  # pragma: no cover - 取决于运行环境
    AsyncSniffer = None  # type: ignore
    DNS = IP = IPv6 = TCP = UDP = None  # type: ignore
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = str(_scapy_exc)


# ---------------------------------------------------------------------------
# 环境变量与小工具
# ---------------------------------------------------------------------------

def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    value = str(os.environ.get(name, "") or "").strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on", "enabled"}


def _endpoint_key(ip: str, port: int) -> str:
    """生成稳定的 endpoint 键；IPv6 加方括号避免歧义。"""
    address = str(ip or "")
    if ":" in address:
        return f"[{address}]:{int(port)}"
    return f"{address}:{int(port)}"


def _is_local_ip(ip: str, local_ips: set[str]) -> bool:
    """判断 IP 是否属于本机。"""
    address = str(ip or "").split("%", 1)[0]
    if address in local_ips:
        return True
    return address == "::1" or address.startswith("127.")


def _normalize_domain(value: Any) -> str:
    """
    规范化域名：小写、去尾部点、处理 bytes / IDNA。
    返回空字符串表示不是可用域名。
    """
    if isinstance(value, bytes):
        try:
            text = value.decode("idna")
        except Exception:
            text = value.decode("utf-8", "ignore")
    else:
        text = str(value or "")
    text = text.strip().lower().rstrip(".")
    if not text:
        return ""
    # 纯 IP 或明显不是域名时直接忽略，避免把 IP 当成站点。
    if text.replace(".", "").isdigit() or ":" in text:
        return ""
    if len(text) > 253 or "." not in text:
        # 单标签域名（localhost 等）不参与站点映射。
        return ""
    return text


def _decode_dns_name(value: Any) -> str:
    """解析 DNS qname / rrname 的 bytes 表示。"""
    return _normalize_domain(value)


def _parse_tls_sni(data: bytes) -> tuple[str | None, bool]:
    """
    从 TLS ClientHello 明文中提取 SNI。

    只读取 TLS 握手头与 server_name 扩展，不解密、不读取应用数据。
    返回 (sni, incomplete)：
      * sni 为域名时表示解析成功；
      * incomplete=True 表示数据还不完整，调用方可以缓存后续 TCP 包；
      * 其它情况返回 (None, False)。
    """
    if len(data) < 5:
        return None, True
    if data[0] != 0x16:  # TLS Handshake record
        return None, False

    record_len = (data[3] << 8) | data[4]
    if len(data) < 5 + record_len:
        return None, True

    handshake = data[5:5 + record_len]
    if len(handshake) < 4:
        return None, True
    if handshake[0] != 0x01:  # ClientHello
        return None, False

    hello_len = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3]
    if len(handshake) < 4 + hello_len:
        return None, True

    body = handshake[4:4 + hello_len]
    # client_version(2) + random(32)
    if len(body) < 34:
        return None, True
    index = 34

    if len(body) < index + 1:
        return None, True
    session_len = body[index]
    index += 1
    if len(body) < index + session_len + 2:
        return None, True
    index += session_len

    cipher_len = (body[index] << 8) | body[index + 1]
    index += 2
    if len(body) < index + cipher_len + 1:
        return None, True
    index += cipher_len

    compression_len = body[index]
    index += 1
    if len(body) < index + compression_len + 2:
        return None, True
    index += compression_len

    extensions_len = (body[index] << 8) | body[index + 1]
    index += 2
    if len(body) < index + extensions_len:
        return None, True
    extensions_end = index + extensions_len

    while index + 4 <= extensions_end:
        ext_type = (body[index] << 8) | body[index + 1]
        ext_len = (body[index + 2] << 8) | body[index + 3]
        index += 4
        if index + ext_len > extensions_end:
            return None, True

        if ext_type == 0x0000:  # server_name
            extension = body[index:index + ext_len]
            if len(extension) < 5:
                return None, True
            list_len = (extension[0] << 8) | extension[1]
            position = 2
            list_end = min(len(extension), 2 + list_len)
            while position + 3 <= list_end:
                name_type = extension[position]
                name_len = (extension[position + 1] << 8) | extension[position + 2]
                position += 3
                if position + name_len > list_end:
                    return None, True
                if name_type == 0:
                    raw_name = extension[position:position + name_len]
                    try:
                        name = raw_name.decode("idna")
                    except Exception:
                        name = raw_name.decode("utf-8", "ignore")
                    name = _normalize_domain(name)
                    return (name or None), False
                position += name_len
            return None, False

        index += ext_len

    return None, False


class TrafficAuditEngine:
    """线程安全的五元组流量审计引擎。"""

    # 常见代理 / 转发程序名称特征。进程名在 Linux 上可能被截断为 15 字符，
    # 所以尽量使用较短且有辨识度的片段。
    DEFAULT_PROXY_NAME_HINTS = (
        "clash",
        "mihomo",
        "v2ray",
        "xray",
        "sing-box",
        "singbox",
        "shadowsocks",
        "shadow",
        "ss-local",
        "ss-server",
        "trojan",
        "hysteria",
        "tuic",
        "naive",
        "mitmproxy",
        "mitmdump",
        "privoxy",
        "squid",
        "tinyproxy",
        "3proxy",
        "gost",
        "brook",
        "tun2socks",
        "redsocks",
        "docker-proxy",
        "frpc",
        "frps",
    )

    # 常见代理监听端口；命中端口也会被标记为代理进程。
    DEFAULT_PROXY_PORTS = {
        1080,    # SOCKS
        1081,    # SOCKS
        1087,    # SOCKS
        1088,    # SOCKS
        7890,    # Clash HTTP
        7891,    # Clash SOCKS
        7892,    # Clash mixed
        7893,
        7897,
        8080,    # HTTP proxy（也可能被普通 Web 服务占用）
        8118,    # Privoxy
        8888,
        8889,
        9090,
        10808,   # v2rayN
        10809,   # v2rayN
        20171,   # v2rayA
        20172,
        20173,
    }

    # 常见服务端口，用于 generic forwarder 判断时排除普通 Web / DB 服务。
    COMMON_SERVICE_PORTS = {
        20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 123, 143, 161, 162,
        389, 443, 445, 465, 514, 587, 636, 993, 995, 1433, 1521, 1883,
        2049, 2375, 2376, 3000, 3306, 3389, 5432, 5672, 5900, 6379,
        8000, 8080, 8443, 9090, 9200, 9300, 11211, 27017,
    }

    # 常见 TLS 端口：只有这些端口的 TCP 载荷才会尝试解析 ClientHello SNI，
    # 避免对普通业务流量做无意义的 bytes 转换。
    TLS_INSPECT_PORTS = {
        443, 465, 587, 853, 993, 995, 2083, 2087, 2096, 8443, 9443,
    }

    # 内置站点别名；site_map.json 会覆盖 / 追加这里的内容。
    DEFAULT_SITE_ALIASES = {
        "baidu.com": "百度",
        "bilibili.com": "哔哩哔哩",
        "b23.tv": "哔哩哔哩",
        "youtube.com": "油管",
        "youtu.be": "油管",
        "google.com": "谷歌",
        "github.com": "GitHub",
        "qq.com": "腾讯",
        "weixin.qq.com": "微信",
        "taobao.com": "淘宝",
        "tmall.com": "天猫",
        "jd.com": "京东",
        "douyin.com": "抖音",
        "tiktok.com": "TikTok",
        "weibo.com": "微博",
        "zhihu.com": "知乎",
        "netflix.com": "Netflix",
        "twitter.com": "X（推特）",
        "x.com": "X（推特）",
        "facebook.com": "Facebook",
        "instagram.com": "Instagram",
        "telegram.org": "Telegram",
        "openai.com": "OpenAI",
        "chatgpt.com": "ChatGPT",
        "cloudflare.com": "Cloudflare",
        "amazon.com": "亚马逊",
        "microsoft.com": "微软",
        "apple.com": "苹果",
        "aliyun.com": "阿里云",
        "tencentcloud.com": "腾讯云",
    }

    UNKNOWN_SITE = "未知站点"

    def __init__(
        self,
        max_logs: int = 500,
        max_flows: int = 5000,
        flow_idle_timeout: float = 120.0,
        sample_window: float = 4.0,
        socket_refresh_interval: float = 2.0,
        site_map_path: str | None = None,
    ) -> None:
        self.max_logs = max(50, min(5000, int(max_logs)))
        self.max_flows = max(200, min(50000, int(max_flows)))
        self.flow_idle_timeout = max(30.0, float(flow_idle_timeout))
        self.sample_window = max(1.0, float(sample_window))
        self.socket_refresh_interval = max(1.0, float(socket_refresh_interval))

        # 允许通过环境变量追加自定义代理特征，避免改代码。
        custom_names = [
            item.strip().lower()
            for item in str(os.environ.get("MONITOR_PROXY_NAME_HINTS", "") or "").split(",")
            if item.strip()
        ]
        self.proxy_name_hints = tuple(
            dict.fromkeys(self.DEFAULT_PROXY_NAME_HINTS + tuple(custom_names))
        )

        custom_ports: set[int] = set()
        for item in str(os.environ.get("MONITOR_PROXY_PORTS", "") or "").split(","):
            item = item.strip()
            if item.isdigit():
                custom_ports.add(int(item))
        self.proxy_ports = set(self.DEFAULT_PROXY_PORTS) | custom_ports

        # 默认关闭“泛化转发进程”识别，避免把普通 Web 服务误判为代理。
        # 需要时可设置 MONITOR_AUDIT_GENERIC_FORWARDER=1。
        self.generic_forwarder = _env_bool("MONITOR_AUDIT_GENERIC_FORWARDER", False)

        self._lock = threading.RLock()
        self._flows: "collections.OrderedDict[tuple[str, str, int, str, int], dict[str, Any]]" = (
            collections.OrderedDict()
        )

        # 以下映射由后台 socket 刷新线程维护，供快照时做进程 / 代理归属判断。
        self._listeners: dict[tuple[str, int], dict[str, Any]] = {}
        self._locals: dict[tuple[str, int], list[dict[str, Any]]] = {}
        self._outbound: dict[int, list[tuple[str, int]]] = {}
        self._proxy_pids: set[int] = set()
        self._local_ips: set[str] = set()
        # target endpoint -> {client_ip, client_port, listen_port, ts}
        self._target_clients: dict[str, dict[str, Any]] = {}

        # ---- 站点识别（DNS / TLS SNI） -----------------------------------
        # 站点别名配置：优先读取 site_map.json，缺失时使用内置字典。
        self.site_map_path = (
            site_map_path
            or os.environ.get("MONITOR_SITE_MAP")
            or os.path.join(os.path.dirname(os.path.abspath(__file__)), "site_map.json")
        )
        self._site_aliases: dict[str, str] = dict(self.DEFAULT_SITE_ALIASES)
        self._site_map_mtime = 0.0
        self._site_cache: dict[str, str] = {}
        self.domain_ttl = max(30.0, _env_float("MONITOR_SITE_TTL", 300.0))
        self.domain_cache_limit = max(500, _env_int("MONITOR_SITE_CACHE_MAX", 10000))

        # flow_id -> (域名, 时间戳, 来源 sni/dns)
        self._flow_domains: dict[str, tuple[str, float, str]] = {}
        # 客户端 IP -> (最近访问域名, 时间戳, 来源)
        self._client_domains: dict[str, tuple[str, float, str]] = {}
        # 目标 IP -> (域名, 时间戳, 来源)，用于 DNS 解析结果与 SNI 反查
        self._ip_domains: dict[str, tuple[str, float, str]] = {}
        # 分片 TLS ClientHello 缓存：flow_id -> {data, last_seen}
        self._tls_buffers: dict[str, dict[str, Any]] = {}

        # ---- 代理在线客户端 ------------------------------------------------
        # key = (proto, client_ip, client_port, listen_port)
        self._client_sessions: dict[tuple[str, str, int, int], dict[str, Any]] = {}
        # 代理监听端口集合，供抓包回调快速判断“是否是代理入站”
        self._proxy_listener_keys: set[tuple[str, int]] = set()
        self._socket_map_ok = False

        self._sniffer: Any = None
        self._running = False
        self._enabled = False
        self._error = ""
        self._message = "抓包审计默认关闭"
        self._iface: str | None = None
        self._started_at = 0.0
        self._generation = 0

        self._total_packets = 0
        self._total_bytes = 0
        self._dropped_flows = 0

        self._stop_event = threading.Event()
        self._janitor_thread: threading.Thread | None = None
        self._last_packet_error = ""
        # 防止并发 start/stop 创建多个抓包线程。
        self._control_lock = threading.Lock()

        # 启动时先加载一次站点别名；之后 janitor 会按文件 mtime 自动热更新。
        self._load_site_map(force=True)

        if not SCAPY_AVAILABLE:
            self._error = (
                "未安装 scapy，流量审计不可用。安装："
                "pip install 'scapy>=2.5,<3.0'"
                + (f"（导入错误：{SCAPY_IMPORT_ERROR}）" if SCAPY_IMPORT_ERROR else "")
            )
            self._message = self._error

    # ------------------------------------------------------------------
    # 公共状态
    # ------------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        """返回当前审计状态（不含流量明细），用于 API / 前端控制。"""
        with self._lock:
            now = time.time()
            stats = {
                "total_packets": int(self._total_packets),
                "total_bytes": int(self._total_bytes),
                "flow_count": len(self._flows),
                "dropped_flows": int(self._dropped_flows),
                "started_at": round(self._started_at, 3) if self._started_at else 0,
                "uptime": round(max(0.0, now - self._started_at), 1)
                if self._started_at
                else 0.0,
            }
            return self._base_payload(stats)

    def _base_payload(self, stats: dict[str, Any]) -> dict[str, Any]:
        """构造前端统一使用的状态结构。"""
        return {
            "available": bool(SCAPY_AVAILABLE),
            "enabled": bool(self._enabled),
            "running": bool(self._running),
            "error": self._error,
            "message": self._message,
            "iface": self._iface or "",
            "generation": int(self._generation),
            "max_logs": int(self.max_logs),
            "max_flows": int(self.max_flows),
            "window": float(self.sample_window),
            "started_at": round(self._started_at, 3) if self._started_at else 0,
            "stats": stats,
            "flows": [],
            "online_clients": {
                "count": 0,
                "local_count": 0,
                "total_count": 0,
                "clients": [],
                "updated_at": 0,
            },
            "site_map": {
                "path": self.site_map_path,
                "entries": len(self._site_aliases),
                # 去重后的站点显示名，供前端“站点快速筛选”下拉框使用。
                # 前端过滤完全在前端完成，这里只负责下发可选项。
                "sites": sorted(set(self._site_aliases.values())),
            },
        }

    # ------------------------------------------------------------------
    # 抓包启停
    # ------------------------------------------------------------------
    def start(self, iface: str | None = None, max_logs: int | None = None) -> dict[str, Any]:
        """线程安全的抓包开启入口；并发调用只会有一个真正执行。"""
        if not self._control_lock.acquire(blocking=False):
            return self.status()
        try:
            return self._start_locked(iface, max_logs)
        finally:
            self._control_lock.release()

    def _start_locked(self, iface: str | None = None, max_logs: int | None = None) -> dict[str, Any]:
        """
        开启抓包。失败时不会抛异常，而是把错误写入 status()["error"]，
        前端据此显示“缺少权限 / 缺少依赖”等提示。

        参数
        ----
        iface:      抓包网卡名；None / 空字符串表示全部网卡。
        max_logs:   本次会话前端最多展示的 flow 数量。
        """
        if not SCAPY_AVAILABLE:
            with self._lock:
                self._enabled = False
                self._running = False
            return self.status()

        with self._lock:
            if self._running:
                return self._base_payload(self._stats_locked())
            if max_logs is not None:
                self.max_logs = max(50, min(5000, int(max_logs)))
            selected_iface = (iface or os.environ.get("MONITOR_CAPTURE_IFACE") or "").strip()
            self._iface = selected_iface or None
            self._error = ""
            self._message = "正在启动抓包…"

        sniffer = None
        errors: list[str] = []

        # 先尝试带 BPF 过滤器（CPU 最低）；如果系统缺少 libpcap / 驱动，
        # 回退为无过滤器，再由 Python 回调过滤。
        for use_filter in (True, False):
            candidate = None
            try:
                candidate = self._build_sniffer(use_filter)
                candidate.start()
                # AsyncSniffer 的异常发生在线程里，给它一点时间暴露出来。
                time.sleep(0.25)
                exception = getattr(candidate, "exception", None)
                if exception:
                    raise RuntimeError(str(exception))
                if not bool(getattr(candidate, "running", False)):
                    raise RuntimeError("抓包线程未能启动")
                sniffer = candidate
                break
            except Exception as exc:  # noqa: BLE001 - 需要把原始错误展示给前端
                errors.append(str(exc))
                if candidate is not None:
                    try:
                        candidate.stop()
                    except Exception:
                        pass
                sniffer = None

        if sniffer is None:
            message = self._friendly_error(errors)
            with self._lock:
                self._enabled = False
                self._running = False
                self._sniffer = None
                self._error = message
                self._message = message
            return self.status()

        with self._lock:
            self._sniffer = sniffer
            self._running = True
            self._enabled = True
            self._error = ""
            self._message = "抓包已开启"
            self._started_at = time.time()
            self._generation += 1
            # 新会话从干净状态开始，避免上一次会话的旧五元组混进来。
            self._flows.clear()
            self._target_clients.clear()
            self._flow_domains.clear()
            self._client_domains.clear()
            self._ip_domains.clear()
            self._tls_buffers.clear()
            self._client_sessions.clear()
            self._proxy_listener_keys.clear()
            self._site_cache.clear()
            self._load_site_map(force=False)
            self._total_packets = 0
            self._total_bytes = 0
            self._dropped_flows = 0
            stats = self._stats_locked()

        # 启动后台维护线程：刷新 socket→PID 映射、清理空闲 flow。
        self._stop_event.clear()
        self._janitor_thread = threading.Thread(
            target=self._janitor_loop,
            name="traffic-audit-janitor",
            daemon=True,
        )
        self._janitor_thread.start()

        payload = self._base_payload(stats)
        payload["message"] = (
            f"抓包已开启（{self._iface or '全部网卡'}）"
            if self._iface
            else "抓包已开启（全部网卡）"
        )
        return payload

    def stop(self) -> dict[str, Any]:
        """线程安全的停止入口。"""
        with self._control_lock:
            return self._stop_locked()

    def _stop_locked(self) -> dict[str, Any]:
        """停止抓包，保留已经采集到的 flow 供前端查看。"""
        with self._lock:
            self._enabled = False
            self._running = False
            sniffer = self._sniffer
            self._sniffer = None

        self._stop_event.set()
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass

        thread = self._janitor_thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.5)
        self._janitor_thread = None

        with self._lock:
            self._message = "抓包已停止"
            self._error = ""
            # 停止抓包后不再统计在线客户端；flow 历史仍保留给前端查看。
            self._client_sessions.clear()
            self._proxy_listener_keys.clear()
            stats = self._stats_locked()
        return self._base_payload(stats)

    def configure(
        self,
        max_logs: int | None = None,
        max_flows: int | None = None,
        window: float | None = None,
    ) -> dict[str, Any]:
        """在线调整展示条数 / 最大 flow 数 / 快照回看窗口。"""
        with self._lock:
            if max_logs is not None:
                self.max_logs = max(50, min(5000, int(max_logs)))
            if max_flows is not None:
                self.max_flows = max(200, min(50000, int(max_flows)))
                while len(self._flows) > self.max_flows:
                    try:
                        self._flows.popitem(last=False)
                        self._dropped_flows += 1
                    except KeyError:
                        break
            if window is not None:
                self.sample_window = max(1.0, min(60.0, float(window)))
            stats = self._stats_locked()
        return self._base_payload(stats)

    def reload_site_map(self) -> dict[str, Any]:
        """手动重新加载 site_map.json；janitor 也会自动检测文件变化。"""
        with self._lock:
            self._load_site_map(force=True)
            self._site_cache.clear()
            return {
                "ok": True,
                "path": self.site_map_path,
                "entries": len(self._site_aliases),
                "sites": sorted(set(self._site_aliases.values())),
            }

    def clear(self) -> dict[str, Any]:
        """清空 flow 与统计；generation 递增，前端会同步清空表格。"""
        with self._lock:
            self._flows.clear()
            self._target_clients.clear()
            self._flow_domains.clear()
            self._client_domains.clear()
            self._ip_domains.clear()
            self._tls_buffers.clear()
            self._client_sessions.clear()
            self._site_cache.clear()
            self._total_packets = 0
            self._total_bytes = 0
            self._dropped_flows = 0
            self._generation += 1
            if self._running:
                self._message = "审计日志已清空"
            stats = self._stats_locked()
        return self._base_payload(stats)

    # ------------------------------------------------------------------
    # 快照
    # ------------------------------------------------------------------
    def snapshot(self, window: float | None = None) -> dict[str, Any]:
        """
        返回最近 window 秒内更新过的 flow 列表。

        为什么只返回“最近更新”的 flow？
        * 前端按 flow id 做 upsert，旧行会保留在浏览器里；
        * 只传增量可以把 WebSocket 数据量控制在很小；
        * 空闲 flow 不会每秒重复发送，避免刷屏和浪费带宽。
        """
        window_value = self.sample_window if window is None else max(0.5, float(window))
        now_mono = time.monotonic()
        now_wall = time.time()

        with self._lock:
            running = self._running
            stats = self._stats_locked()
            if not running:
                payload = self._base_payload(stats)
                payload["flows"] = []
                return payload

            cutoff = now_mono - window_value
            candidates = [
                flow
                for flow in self._flows.values()
                if float(flow.get("last_seen", 0.0)) >= cutoff
            ]
            candidates.sort(key=lambda item: float(item.get("last_seen", 0.0)), reverse=True)
            candidates = candidates[: self.max_logs]

            # 复制一份，避免构建记录时抓包线程继续修改同一字典。
            flows = [dict(flow) for flow in candidates]
            listeners = dict(self._listeners)
            locals_map = dict(self._locals)
            outbound = dict(self._outbound)
            proxy_pids = set(self._proxy_pids)
            local_ips = set(self._local_ips)
            target_clients = {key: dict(value) for key, value in self._target_clients.items()}
            flow_domains = dict(self._flow_domains)
            client_domains = dict(self._client_domains)
            ip_domains = dict(self._ip_domains)
            site_aliases = dict(self._site_aliases)
            client_sessions = {
                key: dict(value) for key, value in self._client_sessions.items()
            }
            generation = self._generation
            stats["recent_flow_count"] = len(flows)

        records: list[dict[str, Any]] = []
        for flow in flows:
            records.append(
                self._record_from_flow(
                    flow,
                    listeners,
                    locals_map,
                    outbound,
                    proxy_pids,
                    local_ips,
                    target_clients,
                    flow_domains,
                    client_domains,
                    ip_domains,
                    site_aliases,
                )
            )

        # 先用本次入站代理记录更新“目标 -> 客户端”关联表，
        # 再给本次出站代理记录补客户端信息。
        for record in records:
            if (
                record["category"] == "proxy"
                and record["direction"] == "in"
                and record["target_ip"]
            ):
                key = _endpoint_key(record["target_ip"], record["target_port"])
                target_clients[key] = {
                    "client_ip": record["client_ip"],
                    "client_port": record["client_port"],
                    "listen_port": record["listen_port"],
                    "ts": now_wall,
                }

        for record in records:
            if (
                record["category"] == "proxy"
                and record["direction"] == "out"
                and not record["client_ip"]
                and record["target_ip"]
            ):
                key = _endpoint_key(record["target_ip"], record["target_port"])
                hit = target_clients.get(key)
                if hit:
                    record["client_ip"] = str(hit.get("client_ip", ""))
                    record["client_port"] = int(hit.get("client_port", 0) or 0)
                    record["listen_port"] = int(hit.get("listen_port", 0) or 0)

        # 回写关联表并清理过期项，防止无限增长。
        expired_before = now_wall - 300.0
        online_clients = self._build_online_clients(client_sessions, now_wall)
        with self._lock:
            # 快照构建期间如果用户点了“清空/重新开始”，不要复活旧关联表。
            if self._generation == generation:
                self._target_clients = {
                    key: value
                    for key, value in target_clients.items()
                    if float(value.get("ts", 0.0)) >= expired_before
                }
            stats = self._stats_locked()
            stats["recent_flow_count"] = len(records)
            stats["online_clients"] = online_clients["count"]

        payload = self._base_payload(stats)
        payload["flows"] = records
        payload["online_clients"] = online_clients
        return payload

    # ------------------------------------------------------------------
    # 数据包回调（scapy 线程）
    # ------------------------------------------------------------------
    def _on_packet(self, packet: Any) -> None:
        """scapy 每收到一个包调用一次；必须保持极轻量。"""
        try:
            proto = ""
            src_ip = ""
            dst_ip = ""
            src_port = 0
            dst_port = 0

            if IP is not None and IP in packet:
                ip_layer = packet[IP]
                src_ip = str(ip_layer.src)
                dst_ip = str(ip_layer.dst)
            elif IPv6 is not None and IPv6 in packet:
                ip_layer = packet[IPv6]
                src_ip = str(ip_layer.src)
                dst_ip = str(ip_layer.dst)
            else:
                return

            if TCP is not None and TCP in packet:
                proto = "TCP"
                layer = packet[TCP]
            elif UDP is not None and UDP in packet:
                proto = "UDP"
                layer = packet[UDP]
            else:
                return

            try:
                src_port = int(layer.sport)
                dst_port = int(layer.dport)
            except (TypeError, ValueError):
                return

            # TCP 需要额外读取 flags（用于清理断开的代理客户端）和载荷
            # （仅用于 DNS over TCP / TLS ClientHello SNI，不解析应用内容）。
            tcp_flags = 0
            payload_bytes = b""
            if proto == "TCP":
                try:
                    tcp_flags = int(getattr(layer, "flags", 0) or 0)
                except (TypeError, ValueError):
                    tcp_flags = 0
                # 只对可能包含 DNS / TLS ClientHello 的端口读取载荷，
                # 避免对普通业务流量做多余的 bytes 复制。
                interesting_port = (
                    src_port == 53
                    or dst_port == 53
                    or src_port in self.TLS_INSPECT_PORTS
                    or dst_port in self.TLS_INSPECT_PORTS
                    or src_port in self.proxy_ports
                    or dst_port in self.proxy_ports
                )
                if interesting_port:
                    try:
                        if layer.payload is not None and len(layer.payload) > 0:
                            payload_bytes = bytes(layer.payload)
                    except Exception:
                        payload_bytes = b""

            try:
                length = int(getattr(packet, "wirelen", 0) or 0)
            except (TypeError, ValueError):
                length = 0
            if length <= 0:
                try:
                    length = len(bytes(packet))
                except Exception:
                    length = 0
            if length <= 0:
                return

            now_mono = time.monotonic()
            now_wall = time.time()
            key = (proto, src_ip, src_port, dst_ip, dst_port)
            flow_id = f"{proto}|{src_ip}|{src_port}|{dst_ip}|{dst_port}"

            with self._lock:
                if not self._running:
                    return
                self._total_packets += 1
                self._total_bytes += length

                flow = self._flows.get(key)
                if flow is None:
                    # 超过上限时淘汰最早插入的 flow，保证内存有界。
                    while len(self._flows) >= self.max_flows:
                        try:
                            self._flows.popitem(last=False)
                            self._dropped_flows += 1
                        except KeyError:
                            break
                    flow = {
                        "id": flow_id,
                        "proto": proto,
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "packets": 0,
                        "bytes": 0,
                        "first_seen": now_mono,
                        "first_seen_wall": now_wall,
                        "last_seen": now_mono,
                        "last_seen_wall": now_wall,
                    }
                    self._flows[key] = flow

                flow["packets"] += 1
                flow["bytes"] += length
                flow["last_seen"] = now_mono
                flow["last_seen_wall"] = now_wall

                # ---- DNS / TLS SNI 站点识别（只看明文头部） ----------------
                if proto == "UDP" and (src_port == 53 or dst_port == 53):
                    self._inspect_dns_packet(packet, src_ip, dst_ip, flow_id, now_wall)
                elif proto == "TCP" and (src_port == 53 or dst_port == 53) and payload_bytes:
                    self._inspect_dns_tcp(payload_bytes, src_ip, dst_ip, flow_id, now_wall)

                if proto == "TCP" and payload_bytes:
                    should_inspect_tls = (
                        dst_port in self.TLS_INSPECT_PORTS
                        or src_port in self.TLS_INSPECT_PORTS
                        or dst_port in self.proxy_ports
                        or src_port in self.proxy_ports
                        or flow_id in self._tls_buffers
                    )
                    if should_inspect_tls:
                        self._inspect_tls(
                            flow_id, payload_bytes, src_ip, dst_ip, now_wall
                        )

                # ---- 代理在线客户端 ---------------------------------------
                # 只处理“外部/本机 -> 代理监听端口”的入站包；socket 表刷新
                # 会负责精确的在线状态，这里作为权限不足时的兜底。
                if (
                    (proto, dst_port) in self._proxy_listener_keys
                    and _is_local_ip(dst_ip, self._local_ips)
                ):
                    self._touch_client_session(
                        proto, src_ip, src_port, dst_port, now_wall, tcp_flags
                    )
        except Exception:
            # 抓包回调里绝不能抛异常，否则 scapy 线程可能退出。
            # 记录最后一处错误，便于诊断（不包含任何包内容）。
            self._last_packet_error = traceback.format_exc(limit=2)
            return

    # ------------------------------------------------------------------
    # DNS / TLS SNI 站点识别
    # ------------------------------------------------------------------
    def _inspect_dns_packet(
        self, packet: Any, src_ip: str, dst_ip: str, flow_id: str, now_wall: float
    ) -> None:
        """解析 UDP DNS 查询 / 响应；只读取域名和 A/AAAA 记录。"""
        if DNS is None:
            return
        try:
            dns = packet.getlayer(DNS)
            if dns is None:
                try:
                    udp = packet[UDP]
                    dns = DNS(bytes(udp.payload))
                except Exception:
                    return
            self._consume_dns(dns, src_ip, dst_ip, flow_id, now_wall)
        except Exception:
            return

    def _inspect_dns_tcp(
        self, payload: bytes, src_ip: str, dst_ip: str, flow_id: str, now_wall: float
    ) -> None:
        """解析 DNS over TCP：前 2 字节是长度前缀。"""
        if DNS is None or len(payload) < 4:
            return
        try:
            length = (payload[0] << 8) | payload[1]
            data = payload[2:2 + length] if length > 0 else payload[2:]
            if not data:
                return
            dns = DNS(data)
            self._consume_dns(dns, src_ip, dst_ip, flow_id, now_wall)
        except Exception:
            return

    def _consume_dns(
        self, dns: Any, src_ip: str, dst_ip: str, flow_id: str, now_wall: float
    ) -> None:
        """把 DNS 查询域名 / 响应 IP 写入关联缓存。"""
        try:
            qr = int(getattr(dns, "qr", 1) or 0)
            qname = ""
            question = getattr(dns, "qd", None)
            if question is not None:
                try:
                    qname = _decode_dns_name(question.qname)
                except Exception:
                    qname = ""

            if qr == 0:
                # 查询方向：记录“谁在查什么域名”。
                if qname:
                    self._remember_domain(
                        self._flow_domains, flow_id, qname, now_wall, "dns"
                    )
                    self._remember_domain(
                        self._client_domains, src_ip, qname, now_wall, "dns"
                    )
                return

            # 响应方向：记录域名，并把 A/AAAA 的 IP 反查到域名。
            if qname:
                self._remember_domain(
                    self._flow_domains, flow_id, qname, now_wall, "dns"
                )
                self._remember_domain(
                    self._client_domains, dst_ip, qname, now_wall, "dns"
                )

            answers = getattr(dns, "an", None)
            if not answers:
                return
            for rr in answers:
                try:
                    rrname = _decode_dns_name(getattr(rr, "rrname", ""))
                    rtype = int(getattr(rr, "type", 0) or 0)
                    rdata = getattr(rr, "rdata", None)
                    if rtype in (1, 28) and rdata:
                        # 优先使用查询名，避免 CNAME 让别名丢失。
                        domain = qname or rrname
                        ip_value = str(rdata)
                        if domain and not _is_local_ip(ip_value, self._local_ips):
                            self._remember_domain(
                                self._ip_domains,
                                ip_value,
                                domain,
                                now_wall,
                                "dns",
                            )
                except Exception:
                    continue
        except Exception:
            return

    def _inspect_tls(
        self, flow_id: str, payload: bytes, src_ip: str, dst_ip: str, now_wall: float
    ) -> None:
        """
        从 TCP 载荷中提取 TLS ClientHello 的 SNI。
        支持 ClientHello 被拆成多个 TCP 包的情况（最多缓存 16 KB）。
        """
        if not payload:
            return
        try:
            state = self._tls_buffers.get(flow_id)
            if state:
                data = bytes(state.get("data", b"")) + payload
            elif payload[0] == 0x16:
                data = payload
            else:
                return

            if len(data) > 16384:
                self._tls_buffers.pop(flow_id, None)
                return

            sni, incomplete = _parse_tls_sni(data)
            if sni:
                self._remember_domain(
                    self._flow_domains, flow_id, sni, now_wall, "sni"
                )
                self._remember_domain(
                    self._client_domains, src_ip, sni, now_wall, "sni"
                )
                # 只把远端目标 IP 映射到域名；本地代理监听 IP 不进入反查表，
                # 避免所有“客户端 -> 代理”的入站流都被标成最后一个站点。
                if not _is_local_ip(dst_ip, self._local_ips):
                    self._remember_domain(
                        self._ip_domains, dst_ip, sni, now_wall, "sni"
                    )
                self._tls_buffers.pop(flow_id, None)
            elif incomplete:
                # 限制缓存数量，避免大量半包导致内存增长。
                if len(self._tls_buffers) >= 1000:
                    try:
                        self._tls_buffers.pop(next(iter(self._tls_buffers)))
                    except StopIteration:
                        pass
                self._tls_buffers[flow_id] = {
                    "data": data,
                    "last_seen": now_wall,
                }
            else:
                self._tls_buffers.pop(flow_id, None)
        except Exception:
            return

    def _remember_domain(
        self,
        mapping: dict[Any, tuple[str, float, str]],
        key: Any,
        domain: Any,
        now_wall: float,
        source: str,
    ) -> None:
        """写入域名缓存，并按上限淘汰最旧项。"""
        normalized = _normalize_domain(domain)
        if not normalized or key is None:
            return
        mapping[str(key)] = (normalized, float(now_wall), source)
        if len(mapping) > self.domain_cache_limit:
            try:
                mapping.pop(next(iter(mapping)))
            except StopIteration:
                pass

    def _load_site_map(self, force: bool = False) -> None:
        """
        加载 site_map.json。文件格式：
            { "baidu.com": "百度", "bilibili.com": "哔哩哔哩" }
        文件缺失或写坏时保留内置默认别名。
        """
        path = self.site_map_path
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            if force:
                self._site_aliases = dict(self.DEFAULT_SITE_ALIASES)
                self._site_map_mtime = 0.0
                self._site_cache.clear()
            return

        if not force and mtime <= self._site_map_mtime:
            return

        aliases = dict(self.DEFAULT_SITE_ALIASES)
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                for key, value in data.items():
                    domain = _normalize_domain(key)
                    if domain and isinstance(value, str) and value.strip():
                        aliases[domain] = value.strip()
            self._site_aliases = aliases
            self._site_map_mtime = mtime
            self._site_cache.clear()
        except Exception:
            # 配置写坏时不覆盖上一次可用配置。
            if force and not self._site_aliases:
                self._site_aliases = aliases

    def _site_alias(self, domain: str, aliases: dict[str, str] | None = None) -> str:
        """把域名映射为站点中文名；支持子域名后缀匹配。"""
        host = _normalize_domain(domain)
        if not host:
            return self.UNKNOWN_SITE

        cached = self._site_cache.get(host)
        if cached:
            return cached

        alias_table = aliases if aliases is not None else self._site_aliases
        alias = alias_table.get(host)
        if not alias:
            best_key = ""
            for key in alias_table:
                if host.endswith("." + key) and len(key) > len(best_key):
                    best_key = key
            alias = alias_table.get(best_key)
        if not alias:
            alias = self.UNKNOWN_SITE

        self._site_cache[host] = alias
        if len(self._site_cache) > self.domain_cache_limit:
            try:
                self._site_cache.pop(next(iter(self._site_cache)))
            except StopIteration:
                pass
        return alias

    def _resolve_domain(
        self,
        flow: dict[str, Any],
        direction: str,
        client: tuple[str, int] | None,
        flow_domains: dict[str, tuple[str, float, str]],
        client_domains: dict[str, tuple[str, float, str]],
        ip_domains: dict[str, tuple[str, float, str]],
        now_wall: float,
    ) -> tuple[str, str, str] | None:
        """
        给一条 flow 找最可能的域名。

        优先级：
        1. 该 flow 自己抓到的 TLS SNI / DNS 查询名（最准确）；
        2. 目标 IP 的 DNS 解析结果；
        3. 入站代理流量：客户端 IP 最近的 DNS/SNI；
        4. 入站本机服务：源 IP 最近的 DNS/SNI。

        出站流量不再用“本机 IP 最近访问的站点”兜底，避免同一台主机
        并发访问多个站点时，把所有出站流都错误标成最后一个站点。
        """
        def fresh(item: tuple[str, float, str] | None) -> bool:
            return bool(item) and (now_wall - float(item[1])) <= self.domain_ttl

        flow_id = str(flow.get("id", ""))
        item = flow_domains.get(flow_id)
        if fresh(item):
            return item

        dst_ip = str(flow.get("dst_ip", ""))
        if not _is_local_ip(dst_ip, self._local_ips):
            item = ip_domains.get(dst_ip)
            if fresh(item):
                return item

        if direction == "in":
            if client:
                item = client_domains.get(str(client[0]))
                if fresh(item):
                    return item
            item = client_domains.get(str(flow.get("src_ip", "")))
            if fresh(item):
                return item

        return None

    # ------------------------------------------------------------------
    # 代理在线客户端
    # ------------------------------------------------------------------
    def _touch_client_session(
        self,
        proto: str,
        client_ip: str,
        client_port: int,
        listen_port: int,
        now_wall: float,
        tcp_flags: int,
    ) -> None:
        """抓包兜底：根据入站包刷新客户端会话；TCP FIN/RST 立即清理。"""
        try:
            key = (proto, str(client_ip), int(client_port), int(listen_port))
            if proto == "TCP" and (tcp_flags & 0x05):
                self._client_sessions.pop(key, None)
                return

            ref = self._listeners.get((proto, int(listen_port)))
            session = self._client_sessions.get(key)
            if session is None:
                self._client_sessions[key] = {
                    "proto": proto,
                    "client_ip": str(client_ip),
                    "client_port": int(client_port),
                    "listen_port": int(listen_port),
                    "first_seen": float(now_wall),
                    "last_seen": float(now_wall),
                    "source": "packet",
                    "scope": "local" if _is_local_ip(client_ip, self._local_ips) else "external",
                    "pid": int(ref["pid"]) if ref else None,
                    "process": str(ref["name"]) if ref else "未知进程",
                }
            else:
                session["last_seen"] = float(now_wall)
                if ref:
                    session["pid"] = int(ref["pid"])
                    session["process"] = str(ref["name"])
        except Exception:
            return

    def _build_online_clients(
        self, sessions: dict[tuple[str, str, int, int], dict[str, Any]], now_wall: float
    ) -> dict[str, Any]:
        """按客户端 IP 聚合在线会话，外部与本地分组统计。"""
        groups: dict[tuple[str, str], dict[str, Any]] = {}

        for session in sessions.values():
            try:
                last_seen = float(session.get("last_seen", 0.0) or 0.0)
                source = str(session.get("source", ""))
                ttl = 120.0 if source == "packet" else 15.0
                if now_wall - last_seen > ttl:
                    continue

                client_ip = str(session.get("client_ip", ""))
                if not client_ip:
                    continue
                scope = str(
                    session.get("scope")
                    or ("local" if _is_local_ip(client_ip, self._local_ips) else "external")
                )
                key = (client_ip, scope)
                group = groups.get(key)
                if group is None:
                    group = {
                        "client_ip": client_ip,
                        "scope": scope,
                        "first_seen": float(session.get("first_seen", last_seen) or last_seen),
                        "last_seen": last_seen,
                        "connections": 0,
                        "listen_ports": set(),
                        "processes": set(),
                        "protocols": set(),
                    }
                    groups[key] = group

                group["first_seen"] = min(
                    group["first_seen"], float(session.get("first_seen", last_seen) or last_seen)
                )
                group["last_seen"] = max(group["last_seen"], last_seen)
                group["connections"] += 1
                if session.get("listen_port"):
                    group["listen_ports"].add(int(session["listen_port"]))
                if session.get("process"):
                    group["processes"].add(str(session["process"]))
                if session.get("proto"):
                    group["protocols"].add(str(session["proto"]))
            except Exception:
                continue

        clients: list[dict[str, Any]] = []
        for group in groups.values():
            first_seen = float(group["first_seen"])
            last_seen = float(group["last_seen"])
            clients.append(
                {
                    "client_ip": group["client_ip"],
                    "scope": group["scope"],
                    "first_seen": round(first_seen, 3),
                    "last_seen": round(last_seen, 3),
                    "duration": round(max(0.0, now_wall - first_seen), 1),
                    "connections": int(group["connections"]),
                    "listen_ports": sorted(group["listen_ports"]),
                    "processes": sorted(group["processes"]),
                    "protocols": sorted(group["protocols"]),
                }
            )

        # 外部客户端排前面，最近活跃的排前面。
        clients.sort(
            key=lambda item: (
                0 if item["scope"] == "external" else 1,
                -float(item["last_seen"]),
            )
        )
        external_count = sum(1 for item in clients if item["scope"] == "external")
        local_count = sum(1 for item in clients if item["scope"] == "local")
        return {
            "count": external_count,
            "local_count": local_count,
            "total_count": len(clients),
            "clients": clients[:1000],
            "updated_at": round(now_wall, 3),
        }

    def _prune_domain_caches(self) -> None:
        """清理过期的 DNS/SNI 缓存、TLS 半包和客户端会话。"""
        now_wall = time.time()
        domain_cutoff = now_wall - self.domain_ttl
        tls_cutoff = now_wall - 30.0
        with self._lock:
            for mapping in (
                self._flow_domains,
                self._client_domains,
                self._ip_domains,
            ):
                stale = [
                    key for key, value in mapping.items()
                    if float(value[1]) < domain_cutoff
                ]
                for key in stale:
                    mapping.pop(key, None)

            stale_tls = [
                key for key, value in self._tls_buffers.items()
                if float(value.get("last_seen", 0.0) or 0.0) < tls_cutoff
            ]
            for key in stale_tls:
                self._tls_buffers.pop(key, None)

            for key, session in list(self._client_sessions.items()):
                ttl = 120.0 if session.get("source") == "packet" else 15.0
                if now_wall - float(session.get("last_seen", 0.0) or 0.0) > ttl:
                    self._client_sessions.pop(key, None)
        # 站点别名文件热更新（修改 site_map.json 后最多 2 秒生效）。
        self._load_site_map(force=False)

    # ------------------------------------------------------------------
    # 后台维护：socket 映射与空闲清理
    # ------------------------------------------------------------------
    def _janitor_loop(self) -> None:
        # 启动后立刻刷新一次，之后按间隔刷新。
        while True:
            try:
                self._check_capture_health()
                self._refresh_socket_map()
                self._evict_idle_flows()
                self._prune_domain_caches()
            except Exception:
                pass
            if self._stop_event.wait(self.socket_refresh_interval):
                break

    def _check_capture_health(self) -> None:
        """检测抓包线程是否因权限 / 驱动问题在后台退出。"""
        with self._lock:
            if not self._running:
                return
            sniffer = self._sniffer
            if sniffer is None:
                return
            exception = getattr(sniffer, "exception", None)
            alive = bool(getattr(sniffer, "running", False))
            if exception or not alive:
                self._running = False
                self._enabled = False
                self._sniffer = None
                detail = f"：{exception}" if exception else "（线程意外退出）"
                self._error = f"抓包线程已停止{detail}"
                self._message = self._error
                self._stop_event.set()

    def _evict_idle_flows(self) -> None:
        cutoff = time.monotonic() - self.flow_idle_timeout
        with self._lock:
            stale_keys = [
                key for key, flow in self._flows.items()
                if float(flow.get("last_seen", 0.0)) < cutoff
            ]
            for key in stale_keys:
                self._flows.pop(key, None)

    def _refresh_socket_map(self) -> None:
        """
        读取系统 socket 表，构建：
        * listeners: (proto, 端口) -> 进程引用（TCP LISTEN / UDP 绑定）
        * locals:    (proto, 本地端口) -> 进程引用列表
        * outbound:  pid -> [(远端 IP, 远端端口), ...]
        * proxy_pids: 被判定为代理的 PID
        * local_ips: 本机 IP 集合
        """
        try:
            connections = psutil.net_connections(kind="inet")
            socket_ok = True
        except (psutil.AccessDenied, PermissionError):
            connections = []
            socket_ok = False
        except Exception:
            connections = []
            socket_ok = False

        local_ips: set[str] = set()
        try:
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    try:
                        if getattr(addr, "family", None) in (socket.AF_INET, socket.AF_INET6):
                            address = str(getattr(addr, "address", "") or "").split("%", 1)[0]
                            if address:
                                local_ips.add(address)
                    except Exception:
                        continue
        except Exception:
            pass
        local_ips.update({"127.0.0.1", "::1"})

        listeners: dict[tuple[str, int], dict[str, Any]] = {}
        locals_map: dict[tuple[str, int], list[dict[str, Any]]] = {}
        outbound: dict[int, list[tuple[str, int]]] = {}
        name_cache: dict[int, str] = {}
        tcp_listen_ports_by_pid: dict[int, set[int]] = {}

        for conn in connections:
            try:
                pid_value = getattr(conn, "pid", None)
                if pid_value is None:
                    continue
                pid = int(pid_value)

                conn_type = getattr(conn, "type", None)
                if conn_type == socket.SOCK_STREAM:
                    proto = "TCP"
                elif conn_type == socket.SOCK_DGRAM:
                    proto = "UDP"
                else:
                    continue

                laddr = getattr(conn, "laddr", None)
                if not laddr:
                    continue
                try:
                    local_port = int(laddr[1])
                except (IndexError, TypeError, ValueError):
                    continue
                if local_port <= 0:
                    continue

                name = name_cache.get(pid)
                if name is None:
                    try:
                        name = psutil.Process(pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        name = f"PID {pid}"
                    except Exception:
                        name = f"PID {pid}"
                    name_cache[pid] = name

                ref = {"pid": pid, "name": str(name), "port": local_port}
                locals_map.setdefault((proto, local_port), []).append(ref)

                if conn_type == socket.SOCK_STREAM:
                    if str(getattr(conn, "status", "")) == psutil.CONN_LISTEN:
                        listeners[(proto, local_port)] = ref
                        tcp_listen_ports_by_pid.setdefault(pid, set()).add(local_port)
                else:
                    # UDP 没有 LISTEN 状态，绑定的本地端口按“服务端口”处理。
                    listeners[(proto, local_port)] = ref

                raddr = getattr(conn, "raddr", None)
                if raddr:
                    try:
                        remote_ip = str(raddr[0])
                        remote_port = int(raddr[1])
                    except (IndexError, TypeError, ValueError):
                        remote_ip = ""
                        remote_port = 0
                    if remote_ip and remote_port > 0 and not _is_local_ip(remote_ip, local_ips):
                        outbound.setdefault(pid, []).append((remote_ip, remote_port))
            except Exception:
                continue

        # 判定代理进程：进程名命中，或监听端口命中常见代理端口。
        proxy_pids: set[int] = set()
        for ref in listeners.values():
            if self._is_proxy_process(ref["name"]) or int(ref["port"]) in self.proxy_ports:
                proxy_pids.add(int(ref["pid"]))

        # 有些代理进程可能只有出站连接、没有明显监听端口（透明代理），
        # 进程名命中且存在出站连接时也纳入。
        for pid, name in name_cache.items():
            if self._is_proxy_process(name) and pid in outbound:
                proxy_pids.add(pid)

        # 可选：泛化识别“有 TCP 监听 + 有出站连接”的进程。
        # 默认关闭，避免把 nginx / 应用服务器误判为代理。
        if self.generic_forwarder:
            for pid, ports in tcp_listen_ports_by_pid.items():
                if pid not in outbound:
                    continue
                if any(port >= 1024 and port not in self.COMMON_SERVICE_PORTS for port in ports):
                    proxy_pids.add(pid)

        # 代理监听端口集合（TCP LISTEN / UDP 绑定）。
        proxy_listeners = {
            (proto, int(ref["port"])): ref
            for (proto, _port), ref in listeners.items()
            if int(ref["pid"]) in proxy_pids
        }

        # 从 socket 表提取“在线代理客户端”：
        # 客户端 -> 代理监听端口的 ESTABLISHED / UDP 连接，按客户端端口区分会话。
        active_clients: dict[tuple[str, str, int, int], dict[str, Any]] = {}
        if proxy_listeners:
            for conn in connections:
                try:
                    conn_type = getattr(conn, "type", None)
                    if conn_type == socket.SOCK_STREAM:
                        proto = "TCP"
                        status = str(getattr(conn, "status", "") or "")
                        if status != psutil.CONN_ESTABLISHED:
                            continue
                    elif conn_type == socket.SOCK_DGRAM:
                        proto = "UDP"
                    else:
                        continue

                    laddr = getattr(conn, "laddr", None)
                    raddr = getattr(conn, "raddr", None)
                    if not laddr or not raddr:
                        continue
                    try:
                        listen_port = int(laddr[1])
                        client_port = int(raddr[1])
                        client_ip = str(raddr[0])
                    except (IndexError, TypeError, ValueError):
                        continue
                    if not client_ip or client_port <= 0:
                        continue

                    ref = proxy_listeners.get((proto, listen_port))
                    if ref is None:
                        continue

                    key = (proto, client_ip, client_port, listen_port)
                    active_clients[key] = {
                        "proto": proto,
                        "client_ip": client_ip,
                        "client_port": client_port,
                        "listen_port": listen_port,
                        "source": "socket",
                        "scope": "local" if _is_local_ip(client_ip, local_ips) else "external",
                        "pid": int(ref["pid"]),
                        "process": str(ref["name"]),
                    }
                except Exception:
                    continue

        now_wall = time.time()
        with self._lock:
            existing_sessions = self._client_sessions
            merged_sessions: dict[tuple[str, str, int, int], dict[str, Any]] = {}

            # socket 表确认的在线会话：保留首次接入时间。
            for key, meta in active_clients.items():
                old = existing_sessions.get(key)
                session = dict(meta)
                session["first_seen"] = (
                    float(old.get("first_seen", now_wall)) if old else now_wall
                )
                session["last_seen"] = now_wall
                merged_sessions[key] = session

            # socket 表读取失败 / UDP 无连接状态时，保留短时间内的旧会话，
            # 避免页面在线人数瞬间归零。
            for key, old in existing_sessions.items():
                if key in merged_sessions:
                    continue
                source = str(old.get("source", ""))
                proto = str(old.get("proto", ""))
                age = now_wall - float(old.get("last_seen", 0.0) or 0.0)
                if source == "socket":
                    if age <= 60.0 and (proto == "UDP" or not socket_ok):
                        merged_sessions[key] = old
                elif source == "packet":
                    ttl = 120.0 if proto == "UDP" else 60.0
                    if age <= ttl:
                        merged_sessions[key] = old

            # 极端情况下限制会话数量，避免长期运行时内存过大。
            if len(merged_sessions) > 20000:
                merged_sessions = dict(
                    sorted(
                        merged_sessions.items(),
                        key=lambda item: float(item[1].get("last_seen", 0.0) or 0.0),
                        reverse=True,
                    )[:20000]
                )

            self._listeners = listeners
            self._locals = locals_map
            self._outbound = outbound
            self._proxy_pids = proxy_pids
            self._local_ips = local_ips
            self._proxy_listener_keys = set(proxy_listeners.keys())
            self._client_sessions = merged_sessions
            self._socket_map_ok = socket_ok

    # ------------------------------------------------------------------
    # 记录构建
    # ------------------------------------------------------------------
    def _record_from_flow(
        self,
        flow: dict[str, Any],
        listeners: dict[tuple[str, int], dict[str, Any]],
        locals_map: dict[tuple[str, int], list[dict[str, Any]]],
        outbound: dict[int, list[tuple[str, int]]],
        proxy_pids: set[int],
        local_ips: set[str],
        target_clients: dict[str, dict[str, Any]],
        flow_domains: dict[str, tuple[str, float, str]],
        client_domains: dict[str, tuple[str, float, str]],
        ip_domains: dict[str, tuple[str, float, str]],
        site_aliases: dict[str, str],
    ) -> dict[str, Any]:
        """把一条聚合 flow 转换成前端可展示的记录，并判断本机/代理归属。"""
        proto = str(flow.get("proto", ""))
        src_ip = str(flow.get("src_ip", ""))
        dst_ip = str(flow.get("dst_ip", ""))
        src_port = int(flow.get("src_port", 0) or 0)
        dst_port = int(flow.get("dst_port", 0) or 0)

        src_local = _is_local_ip(src_ip, local_ips)
        dst_local = _is_local_ip(dst_ip, local_ips)

        category = "other"
        direction = "transit"
        ref: dict[str, Any] | None = None
        client: tuple[str, int] | None = None
        target: tuple[str, int] | None = None
        listen_port = 0

        # 情况 A：包进入本机的某个监听端口（客户端 -> 本机服务 / 代理）。
        listener = listeners.get((proto, dst_port)) if dst_local else None
        if listener is not None:
            direction = "in"
            ref = listener
            pid = int(ref["pid"])
            if pid in proxy_pids:
                category = "proxy"
                listen_port = dst_port
                client = (src_ip, src_port)
                # 从该代理进程的出站连接里找一个最像“外网目标”的地址。
                candidates = outbound.get(pid) or []
                filtered = [
                    item for item in candidates
                    if int(item[1]) not in (53, 5353) and not _is_local_ip(item[0], local_ips)
                ]
                if filtered:
                    target = filtered[0]
                elif candidates:
                    target = candidates[0]
            else:
                category = "local"

        # 情况 B：包从本机某个 socket 发出（本机进程 / 代理 -> 外网）。
        elif src_local:
            direction = "out"
            refs = locals_map.get((proto, src_port)) or []
            ref = refs[0] if refs else None
            if ref is not None and int(ref["pid"]) in proxy_pids:
                category = "proxy"
                target = (dst_ip, dst_port)
                hit = target_clients.get(_endpoint_key(dst_ip, dst_port))
                if hit:
                    client = (
                        str(hit.get("client_ip", "")),
                        int(hit.get("client_port", 0) or 0),
                    )
                    listen_port = int(hit.get("listen_port", 0) or 0)
            else:
                category = "local"

        # 情况 C：目的地址是本机，但没有找到监听 socket（例如 socket 表权限不足）。
        elif dst_local:
            direction = "in"
            category = "local"

        # 情况 D：源和目的都不是本机（开启混杂模式或转发/路由场景）。
        else:
            direction = "transit"
            category = "other"

        process_name = str(ref["name"]) if ref else "未知进程"
        pid_value = int(ref["pid"]) if ref else None

        client_scope = ""
        if client:
            client_scope = "local" if _is_local_ip(client[0], local_ips) else "external"

        domain_info = self._resolve_domain(
            flow,
            direction,
            client,
            flow_domains,
            client_domains,
            ip_domains,
            time.time(),
        )
        domain = domain_info[0] if domain_info else ""
        site_source = domain_info[2] if domain_info else ""
        site = self._site_alias(domain, site_aliases)

        return {
            "id": str(flow.get("id", "")),
            "category": category,
            "direction": direction,
            "proto": proto,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "process": process_name,
            "pid": pid_value,
            "client_ip": client[0] if client else "",
            "client_port": int(client[1]) if client else 0,
            "client_scope": client_scope,
            "listen_port": int(listen_port) if listen_port else 0,
            "target_ip": target[0] if target else "",
            "target_port": int(target[1]) if target else 0,
            "domain": domain,
            "site": site,
            "site_source": site_source,
            "packets": int(flow.get("packets", 0) or 0),
            "bytes": int(flow.get("bytes", 0) or 0),
            "first_seen": round(float(flow.get("first_seen_wall", 0.0) or 0.0), 3),
            "last_seen": round(float(flow.get("last_seen_wall", 0.0) or 0.0), 3),
            "age": round(
                max(0.0, time.monotonic() - float(flow.get("first_seen", 0.0) or 0.0)), 1
            ),
        }

    # ------------------------------------------------------------------
    # 杂项
    # ------------------------------------------------------------------
    def _is_proxy_process(self, name: str) -> bool:
        lower = str(name or "").lower()
        return any(hint in lower for hint in self.proxy_name_hints)

    def _stats_locked(self) -> dict[str, Any]:
        """必须在持有 self._lock 时调用。"""
        now = time.time()
        return {
            "total_packets": int(self._total_packets),
            "total_bytes": int(self._total_bytes),
            "flow_count": len(self._flows),
            "recent_flow_count": 0,
            "dropped_flows": int(self._dropped_flows),
            "started_at": round(self._started_at, 3) if self._started_at else 0,
            "uptime": round(max(0.0, now - self._started_at), 1) if self._started_at else 0.0,
        }

    def _build_sniffer(self, use_filter: bool) -> Any:
        if AsyncSniffer is None:
            raise RuntimeError("scapy 不可用")
        kwargs: dict[str, Any] = {
            "prn": self._on_packet,
            "store": False,
            "promisc": False,
        }
        if self._iface:
            kwargs["iface"] = self._iface
        if use_filter:
            # 只抓 IPv4/IPv6 的 TCP/UDP，最大程度降低内核 -> 用户态的数据量。
            kwargs["filter"] = "(ip or ip6) and (tcp or udp)"
        return AsyncSniffer(**kwargs)

    def _friendly_error(self, errors: list[str]) -> str:
        joined = " | ".join(error for error in errors if error)
        lower = joined.lower()
        if (
            "permission" in lower
            or "not permitted" in lower
            or "operation not permitted" in lower
            or "npcap" in lower
            or "winpcap" in lower
            or "access is denied" in lower
        ):
            return (
                "启动抓包失败：需要 root / CAP_NET_RAW 权限。"
                "Linux 可用 sudo 运行，或给 Python 授予 cap_net_raw,cap_net_admin；"
                "Windows 需安装 Npcap 并以管理员身份运行。"
                f" 原始错误：{joined or '未知错误'}"
            )
        return f"启动抓包失败：{joined or '未知错误'}"
