#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
网卡基础监控与实时速率采样模块
================================

设计目标
--------
1. 与主程序解耦：本文件不依赖 app.py，可以被任何 Python 程序直接 import。
2. 自动枚举本机所有网卡（物理网卡、虚拟网卡、网桥、Docker/veth 等），
   并自动标记回环网卡（lo / lo0 / loopback），默认在“汇总流量”时排除回环。
3. 使用 psutil 的累计计数器做两次采样差值，计算实时上行 / 下行速率，
   不抓包、不需要 root 权限，CPU 开销极低。
4. 输出每张网卡的 IPv4、MAC、链路状态、实时速率、累计上传 / 下载字节，
   以及每张网卡在总流量中的占比，方便前端做“占比条”。

单独使用示例
------------
    from net_monitor import NetworkSampler
    import time

    sampler = NetworkSampler()
    sampler.warm_up()              # 建立计数器基线
    time.sleep(1)
    data = sampler.sample()        # 1 秒后再采样，即可得到速率
    print(data["total_download_speed"], data["interfaces"])

说明
----
* psutil 的 net_io_counters(pernic=True) 在 Linux 上读取的是
  /proc/net/dev，累计值从系统启动开始计算，重启后归零。
* 虚拟网卡（docker0、veth、br-xxx、tun0 等）也会被列出，
  是否纳入“总吞吐”由 is_loopback 与调用方决定；本模块的总量只排除回环。
* 部分虚拟网卡的 speed_mbps 为 0，这是正常的（驱动没有上报协商速率）。
"""

from __future__ import annotations

import os
import socket
import time
from typing import Any

import psutil

# 常见回环网卡名称；不同系统/容器环境可能不同，最终还会结合 IP 判断。
_LOOPBACK_NAMES = {"lo", "lo0", "loopback"}


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

def _env_float(name: str, default: float) -> float:
    """读取环境变量为浮点数，非法值回退默认值。"""
    try:
        value = float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default
    return value


def _safe_int(value: Any, default: int = 0) -> int:
    """尽量转换为 int，失败返回默认值。"""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _round(value: Any, digits: int = 1) -> float:
    """尽量转换为 float 并保留小数位。"""
    try:
        return round(float(value), digits)
    except (TypeError, ValueError):
        return 0.0


def _looks_like_mac(address: Any) -> bool:
    """判断字符串是否像 MAC 地址，兼容冒号与短横线写法。"""
    text = str(address or "").strip()
    if len(text) < 11:
        return False
    parts = text.replace("-", ":").split(":")
    return len(parts) == 6 and all(len(part) == 2 for part in parts)


def _is_loopback(name: str, ipv4: list[str], ipv6: list[str]) -> bool:
    """
    判断是否为回环网卡：
    * 名称是 lo / lo0 / loopback；
    * 或地址中包含 127.0.0.0/8 或 ::1。
    """
    lower = str(name or "").lower()
    if lower in _LOOPBACK_NAMES or "loopback" in lower:
        return True
    for ip in ipv4:
        if ip == "127.0.0.1" or ip.startswith("127."):
            return True
    for ip in ipv6:
        if ip == "::1":
            return True
    return False


# ---------------------------------------------------------------------------
# 网卡枚举
# ---------------------------------------------------------------------------

def list_interfaces(include_loopback: bool = True) -> list[dict[str, Any]]:
    """
    枚举本机网卡基础信息。

    参数
    ----
    include_loopback:
        True  返回全部网卡（回环会被标记 is_loopback=True）；
        False 直接过滤掉回环网卡，适合“网卡列表 / 下拉框”场景。

    返回字段
    --------
    name        网卡名，例如 eth0、ens33、wlan0、docker0
    mac         首选 MAC 地址（可能为空，虚拟网卡常见）
    macs        全部 MAC 地址
    ipv4        IPv4 地址列表
    ipv6        IPv6 地址列表（已去掉 %scope 后缀）
    is_up       链路是否 UP（来自 psutil.net_if_stats）
    speed_mbps  协商速率（Mbps，部分虚拟网卡为 0）
    mtu         MTU
    is_loopback 是否回环网卡
    """
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        addrs = {}

    try:
        stats = psutil.net_if_stats()
    except Exception:
        stats = {}

    try:
        io_counters = psutil.net_io_counters(pernic=True)
    except Exception:
        io_counters = {}

    names = sorted(set(addrs) | set(stats) | set(io_counters))
    interfaces: list[dict[str, Any]] = []

    for name in names:
        macs: list[str] = []
        ipv4: list[str] = []
        ipv6: list[str] = []

        for addr in addrs.get(name, []):
            try:
                address = str(getattr(addr, "address", "") or "").strip()
                if not address:
                    continue
                family = getattr(addr, "family", None)

                if family == socket.AF_INET:
                    ipv4.append(address.split("%", 1)[0])
                elif family == socket.AF_INET6:
                    ipv6.append(address.split("%", 1)[0])
                elif _looks_like_mac(address):
                    # Windows / Linux 的 MAC 地址可能出现在不同 family 下，
                    # 这里用格式判断最稳妥。
                    upper = address.upper()
                    if upper not in macs:
                        macs.append(upper)
            except Exception:
                continue

        stat = stats.get(name)
        speed_mbps = 0
        mtu = 0
        is_up = False
        if stat is not None:
            speed_mbps = max(0, _safe_int(getattr(stat, "speed", 0)))
            mtu = max(0, _safe_int(getattr(stat, "mtu", 0)))
            is_up = bool(getattr(stat, "isup", False))

        loopback = _is_loopback(name, ipv4, ipv6)
        if not include_loopback and loopback:
            continue

        counter = io_counters.get(name)
        interfaces.append(
            {
                "name": str(name),
                "mac": macs[0] if macs else "",
                "macs": macs,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "is_up": is_up,
                "speed_mbps": speed_mbps,
                "mtu": mtu,
                "is_loopback": loopback,
                "bytes_sent": _safe_int(getattr(counter, "bytes_sent", 0)),
                "bytes_recv": _safe_int(getattr(counter, "bytes_recv", 0)),
                "packets_sent": _safe_int(getattr(counter, "packets_sent", 0)),
                "packets_recv": _safe_int(getattr(counter, "packets_recv", 0)),
            }
        )

    # 物理 / 已启用网卡优先，回环放最后，界面更符合日常使用习惯。
    interfaces.sort(
        key=lambda item: (
            bool(item.get("is_loopback")),
            not bool(item.get("is_up")),
            str(item.get("name", "")).lower(),
        )
    )
    return interfaces


# ---------------------------------------------------------------------------
# 速率采样器
# ---------------------------------------------------------------------------

class NetworkSampler:
    """
    有状态的网卡速率采样器。

    每次 sample() 需要与上一次采样间隔约 1 秒；
    首次 sample() 或 warm_up() 之后的第一帧会得到真实速率。
    """

    def __init__(self) -> None:
        # name -> (累计发送字节, 累计接收字节)
        self._prev: dict[str, tuple[int, int]] = {}
        # 上一次采样的 monotonic 时间点
        self._prev_at = time.monotonic()
        # 最近一次完整结果，便于其他模块读取
        self.latest: dict[str, Any] | None = None
        # 网卡超速告警阈值（MB/s），默认 0 表示仅由前端阈值判断
        self.speed_alert_mbps = max(0.0, _env_float("MONITOR_NIC_SPEED_ALERT_MBPS", 0.0))

    # ---- 基线 -------------------------------------------------------------
    def warm_up(self) -> None:
        """建立计数器基线，避免第一帧速率全是 0。"""
        try:
            counters = psutil.net_io_counters(pernic=True)
            self._prev = {
                str(name): (_safe_int(counter.bytes_sent), _safe_int(counter.bytes_recv))
                for name, counter in counters.items()
            }
        except Exception:
            self._prev = {}
        self._prev_at = time.monotonic()

    # ---- 采样 -------------------------------------------------------------
    def sample(self, now: float | None = None) -> dict[str, Any]:
        """
        采集一次网卡快照。

        参数
        ----
        now:
            可选的 monotonic 时间戳。主程序传入本次采集开始时间，
            可以更准确地把“采集本身耗时”计入间隔。

        返回
        ----
        {
          "interfaces": [...],                  # 全部网卡（含回环）
          "total_upload_speed": float,          # 非回环网卡上行合计 B/s
          "total_download_speed": float,        # 非回环网卡下行合计 B/s
          "total_bytes_sent": int,              # 非回环网卡累计发送
          "total_bytes_recv": int,              # 非回环网卡累计接收
          "physical_count": int,                # 非回环网卡数量
          "down_count": int,                    # 非回环且链路断开的数量
          "alerts": [...],                      # 断连 / 超速告警
          "thresholds": {...}                   # 后端阈值提示
        }
        """
        started = time.monotonic() if now is None else float(now)
        elapsed = max(0.05, started - self._prev_at)

        interfaces = list_interfaces(include_loopback=True)
        try:
            counters = psutil.net_io_counters(pernic=True)
        except Exception:
            counters = {}

        current: dict[str, tuple[int, int]] = {}
        rows: list[dict[str, Any]] = []

        for meta in interfaces:
            name = str(meta["name"])
            counter = counters.get(name)

            sent = _safe_int(getattr(counter, "bytes_sent", meta.get("bytes_sent", 0)))
            recv = _safe_int(getattr(counter, "bytes_recv", meta.get("bytes_recv", 0)))
            packets_sent = _safe_int(
                getattr(counter, "packets_sent", meta.get("packets_sent", 0))
            )
            packets_recv = _safe_int(
                getattr(counter, "packets_recv", meta.get("packets_recv", 0))
            )

            upload_speed = 0.0
            download_speed = 0.0
            previous = self._prev.get(name)
            if previous is not None:
                # 计数器回绕 / 网卡重启时可能出现负值，这里钳制为 0。
                upload_speed = max(0, sent - previous[0]) / elapsed
                download_speed = max(0, recv - previous[1]) / elapsed

            current[name] = (sent, recv)
            row = {
                **meta,
                "upload_speed": round(upload_speed, 1),
                "download_speed": round(download_speed, 1),
                "bytes_sent": sent,
                "bytes_recv": recv,
                "packets_sent": packets_sent,
                "packets_recv": packets_recv,
                "upload_share": 0.0,
                "download_share": 0.0,
                "traffic_share": 0.0,
                "is_counted": not bool(meta.get("is_loopback")),
            }
            rows.append(row)

        self._prev = current
        self._prev_at = started

        # 汇总时排除回环，避免本机内部通信把“真实网络流量”撑大。
        physical = [row for row in rows if row["is_counted"]]
        total_upload = sum(row["upload_speed"] for row in physical)
        total_download = sum(row["download_speed"] for row in physical)
        total_sent = sum(row["bytes_sent"] for row in physical)
        total_recv = sum(row["bytes_recv"] for row in physical)
        total_bytes = total_sent + total_recv

        # 计算实时速率占比与累计流量占比。
        for row in physical:
            if total_download > 0:
                row["download_share"] = round(row["download_speed"] / total_download * 100, 1)
            if total_upload > 0:
                row["upload_share"] = round(row["upload_speed"] / total_upload * 100, 1)
            if total_bytes > 0:
                row["traffic_share"] = round(
                    (row["bytes_sent"] + row["bytes_recv"]) / total_bytes * 100, 1
                )

        # ---- 断连 / 超速告警 ------------------------------------------------
        alerts: list[dict[str, Any]] = []
        speed_limit = self.speed_alert_mbps * 1024 * 1024
        for row in physical:
            # 只对“曾经有流量”的网卡做断连告警，避免未使用的虚拟适配器
            # （0 B、始终 down）产生大量噪音。
            if not row["is_up"] and (row["bytes_sent"] + row["bytes_recv"]) > 0:
                alerts.append(
                    {
                        "type": "link_down",
                        "level": "danger",
                        "iface": row["name"],
                        "message": f"网卡 {row['name']} 链路已断开",
                    }
                )
            elif speed_limit > 0 and max(row["upload_speed"], row["download_speed"]) > speed_limit:
                alerts.append(
                    {
                        "type": "speed",
                        "level": "warn",
                        "iface": row["name"],
                        "message": (
                            f"网卡 {row['name']} 速率超过阈值 "
                            f"{self.speed_alert_mbps:.1f} MB/s"
                        ),
                    }
                )

        result = {
            "interfaces": rows,
            "total_upload_speed": round(total_upload, 1),
            "total_download_speed": round(total_download, 1),
            "total_bytes_sent": total_sent,
            "total_bytes_recv": total_recv,
            "physical_count": len(physical),
            "down_count": sum(1 for row in physical if not row["is_up"]),
            "alerts": alerts,
            "thresholds": {
                "speed_alert_mbps": round(self.speed_alert_mbps, 2),
                "source": "env" if self.speed_alert_mbps > 0 else "frontend",
            },
        }
        self.latest = result
        return result
