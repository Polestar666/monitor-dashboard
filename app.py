#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本机系统监控面板
================

一个自用的、纯内网的本机监控服务（主程序 + 两个可复用采集模块）：

* 后端：FastAPI + psutil + scapy，通过 WebSocket 默认每 1 秒推送一次系统快照
* 前端：内嵌 HTML + TailwindCSS + Chart.js，深色仪表盘风格，无刷新更新
* 默认监听 0.0.0.0:8000，局域网设备可直接访问
* 可选流量审计：仅抓取 TCP/UDP 五元组、DNS 域名与 TLS SNI 明文头，
  不解密 HTTPS、不解析应用层内容；需要 root / CAP_NET_RAW（Windows 需 Npcap）
* 代理在线人数：按客户端 IP 去重统计在线人数，断开自动清理
* 正在访问 / App 时长 / 流量 Top：基于站点自动统计，本地保存
* 访问站点识别：DNS / TLS SNI → site_map.json 中文站点别名

启动：
    python app.py

依赖安装：
    pip install -r requirements.txt

说明：
    * 所有指标采集函数都做了独立异常保护，单项读取失败不会拖垮服务。
    * Windows 下 psutil 通常无法读取 CPU 温度，页面会显示“不可用”，这是正常现象。
    * 服务没有登录认证，请仅在可信内网使用，不要直接暴露到公网。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import platform
import socket
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import psutil
import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

# 新增模块（与原项目解耦，可单独 import 使用）：
#   net_monitor.py   网卡枚举 + 实时速率 / 累计流量采样
#   traffic_audit.py 抓包五元组审计、进程映射、代理转发识别
from net_monitor import NetworkSampler
from traffic_audit import TrafficAuditEngine

# ---------------------------------------------------------------------------
# 基础配置
# ---------------------------------------------------------------------------

# 低占用默认：主快照 1 秒一次、5 秒刷新一次进程 TOP5。
# 需要更省资源时可设置环境变量 MONITOR_SAMPLE_INTERVAL=2、MONITOR_PROCESS_INTERVAL=10。
def _env_float(name: str, default: float) -> float:
    """读取环境变量中的秒数，非法值或过小值回退到安全范围。"""
    try:
        value = float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default
    return min(60.0, max(0.5, value))


def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 1000000) -> int:
    """读取环境变量中的整数并限制范围，非法值回退默认值。"""
    try:
        value = int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default
    return min(maximum, max(minimum, value))


SAMPLE_INTERVAL = _env_float("MONITOR_SAMPLE_INTERVAL", 1.0)
PROCESS_INTERVAL = _env_float("MONITOR_PROCESS_INTERVAL", 5.0)
APP_TITLE = "本机系统监控面板"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("system-monitor")

# 流量审计引擎是全局单例：前端通过 /api/audit/* 控制启停，
# 采集到的最近 flow 会随每次 WebSocket 快照一起下发。
AUDIT = TrafficAuditEngine(
    max_logs=_env_int("MONITOR_AUDIT_MAX_LOGS", 500, 50, 5000),
    max_flows=_env_int("MONITOR_AUDIT_MAX_FLOWS", 5000, 200, 50000),
    sample_window=_env_float("MONITOR_AUDIT_WINDOW", 4.0),
)


# ---------------------------------------------------------------------------
# 通用工具函数
# ---------------------------------------------------------------------------

def _safe_float(value: Any, default: float = 0.0) -> float:
    """把任意值尽量转换为 float，失败时返回默认值。"""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    """把任意值尽量转换为 int，失败时返回默认值。"""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _round(value: Any, digits: int = 1) -> float:
    return round(_safe_float(value), digits)


def get_cpu_model() -> str:
    """尽量获取可读的 CPU 型号名称（Windows / Linux / macOS）。"""
    system = platform.system()

    if system == "Windows":
        try:
            import winreg  # 仅 Windows 可用

            key_path = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if str(value).strip():
                    return str(value).strip()
        except Exception:
            logger.debug("读取 Windows CPU 型号失败", exc_info=True)

    elif system == "Linux":
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.lower().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            logger.debug("读取 /proc/cpuinfo 失败", exc_info=True)

    elif system == "Darwin":
        try:
            import subprocess

            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                timeout=2,
                stderr=subprocess.DEVNULL,
            ).strip()
            if out:
                return out
        except Exception:
            logger.debug("读取 macOS CPU 型号失败", exc_info=True)

    return platform.processor().strip() or platform.machine() or "未知处理器"


def _looks_like_mac(address: Any) -> bool:
    """判断字符串是否像 MAC 地址，兼容冒号和短横线格式。"""
    text = str(address or "").strip()
    if len(text) < 11:
        return False
    parts = text.replace("-", ":").split(":")
    return len(parts) == 6 and all(len(p) == 2 for p in parts)


def collect_interface_meta() -> list[dict[str, Any]]:
    """
    采集网卡基础信息：名称、MAC、IPv4/IPv6、链路状态、协商速率。
    任何一步失败都只返回当前已经拿到的信息。
    """
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        logger.debug("读取网卡地址失败", exc_info=True)
        addrs = {}

    try:
        stats = psutil.net_if_stats()
    except Exception:
        logger.debug("读取网卡状态失败", exc_info=True)
        stats = {}

    try:
        io_counters = psutil.net_io_counters(pernic=True)
    except Exception:
        logger.debug("读取网卡计数器失败", exc_info=True)
        io_counters = {}

    names = sorted(set(addrs) | set(stats) | set(io_counters))
    interfaces: list[dict[str, Any]] = []

    for name in names:
        macs: list[str] = []
        ipv4: list[str] = []
        ipv6: list[str] = []

        for addr in addrs.get(name, []):
            try:
                family = addr.family
                address = str(addr.address or "").strip()
                if not address:
                    continue
                if family == socket.AF_INET:
                    ipv4.append(address.split("%", 1)[0])
                elif family == socket.AF_INET6:
                    ipv6.append(address.split("%", 1)[0])
                elif _looks_like_mac(address):
                    if address not in macs:
                        macs.append(address.upper())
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

        loopback = (
            "loopback" in name.lower()
            or name.lower() in {"lo", "lo0"}
            or any(ip.startswith("127.") or ip == "::1" for ip in ipv4 + ipv6)
        )

        interfaces.append(
            {
                "name": name,
                "mac": macs[0] if macs else "",
                "macs": macs,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "is_up": is_up,
                "speed_mbps": speed_mbps,
                "mtu": mtu,
                "is_loopback": loopback,
            }
        )

    # 活动网卡优先，回环放最后，界面更符合日常使用习惯。
    interfaces.sort(
        key=lambda item: (item["is_loopback"], not item["is_up"], item["name"].lower())
    )
    return interfaces


def collect_disks() -> list[dict[str, Any]]:
    """采集所有可见磁盘分区的容量信息，无法访问的分区自动跳过。"""
    disks: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    try:
        partitions = psutil.disk_partitions(all=False)
    except Exception:
        logger.debug("读取磁盘分区失败", exc_info=True)
        return disks

    for part in partitions:
        try:
            key = (str(part.device), str(part.mountpoint))
            if key in seen:
                continue
            seen.add(key)

            # Windows 上光驱等设备可能没有文件系统，直接跳过。
            if sys.platform == "win32" and not part.fstype:
                continue

            usage = psutil.disk_usage(part.mountpoint)
            if usage.total <= 0:
                continue

            disks.append(
                {
                    "device": str(part.device),
                    "mountpoint": str(part.mountpoint),
                    "fstype": str(part.fstype or ""),
                    "total": _safe_int(usage.total),
                    "used": _safe_int(usage.used),
                    "free": _safe_int(usage.free),
                    "percent": _round(usage.percent, 1),
                }
            )
        except (PermissionError, OSError):
            # 未挂载、权限不足、光驱无介质等都属于可忽略情况。
            continue
        except Exception:
            logger.debug("读取分区 %s 失败", getattr(part, "mountpoint", "?"), exc_info=True)
            continue

    disks.sort(key=lambda item: item["mountpoint"].lower())
    return disks


def collect_machine_info() -> dict[str, Any]:
    """采集机器静态配置，只在服务启动时执行一次。"""
    try:
        virtual_memory = psutil.virtual_memory()
        total_memory = _safe_int(virtual_memory.total)
    except Exception:
        logger.debug("读取总内存失败", exc_info=True)
        total_memory = 0

    disks = collect_disks()
    total_disk = sum(disk["total"] for disk in disks)

    try:
        boot_time = _safe_float(psutil.boot_time())
    except Exception:
        boot_time = 0.0

    physical_cores = _safe_int(psutil.cpu_count(logical=False))
    logical_cores = _safe_int(psutil.cpu_count(logical=True)) or psutil.cpu_count() or 1

    return {
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "os_name": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "cpu_model": get_cpu_model(),
        "cpu_cores_physical": physical_cores,
        "cpu_cores_logical": logical_cores,
        "total_memory": total_memory,
        "total_disk": total_disk,
        "boot_time": boot_time,
        "python_version": platform.python_version(),
        "interfaces": collect_interface_meta(),
    }


def collect_cpu_temperature() -> dict[str, Any]:
    """
    读取 CPU 温度。psutil 在部分平台/设备上不提供温度传感器，
    此时返回 available=False，前端显示“不可用”，不产生异常。
    """
    result: dict[str, Any] = {
        "available": False,
        "current": None,
        "sensors": [],
        "reason": "",
    }

    try:
        readings = psutil.sensors_temperatures()
    except AttributeError:
        result["reason"] = "当前系统未提供 psutil 温度接口"
        return result
    except Exception as exc:
        logger.debug("读取温度传感器失败: %s", exc, exc_info=True)
        result["reason"] = "读取温度传感器失败"
        return result

    if not readings:
        result["reason"] = "未发现温度传感器"
        return result

    # 优先使用常见的 CPU 温度芯片，避免把 NVMe/GPU 温度误当成 CPU。
    cpu_hints = ("coretemp", "k10temp", "zenpower", "cpu", "soc", "package", "thermal")
    ignored_hints = ("gpu", "nvme", "ssd", "disk", "wifi", "battery", "pch", "amdgpu", "nouveau")

    preferred_chips = [
        chip for chip in readings
        if any(hint in chip.lower() for hint in cpu_hints)
        and not any(hint in chip.lower() for hint in ignored_hints)
    ]
    fallback_chips = [
        chip for chip in readings
        if not any(hint in chip.lower() for hint in ignored_hints)
    ]
    selected_chips = preferred_chips or fallback_chips
    if not selected_chips:
        result["reason"] = "仅发现非 CPU 温度传感器"
        return result

    sensors: list[dict[str, Any]] = []
    for chip in selected_chips:
        for entry in readings.get(chip, []) or []:
            try:
                current = _safe_float(getattr(entry, "current", 0.0), -999.0)
                if current < -40 or current > 150:
                    continue
                sensors.append(
                    {
                        "chip": chip,
                        "label": str(getattr(entry, "label", "") or chip),
                        "current": round(current, 1),
                        "high": _round(getattr(entry, "high", 0) or 0, 1) or None,
                        "critical": _round(getattr(entry, "critical", 0) or 0, 1) or None,
                    }
                )
            except Exception:
                continue

    if not sensors:
        result["reason"] = "温度传感器存在，但没有可用的读数"
        return result

    result["available"] = True
    result["current"] = round(max(sensor["current"] for sensor in sensors), 1)
    result["sensors"] = sensors[:8]
    result["reason"] = ""
    return result


# ---------------------------------------------------------------------------
# 系统数据采集器
# ---------------------------------------------------------------------------

class SystemCollector:
    """有状态的采集器：网卡速率由 NetworkSampler 维护，进程 CPU 由本类维护。"""

    def __init__(self) -> None:
        self.machine: dict[str, Any] = {}
        self.logical_cores = max(1, _safe_int(psutil.cpu_count(logical=True), 1))

        # 网卡速率采样器（独立模块），内部维护上一次计数器基线。
        self.net_sampler = NetworkSampler()
        self._prev_process_cpu: dict[int, tuple[float, float]] = {}
        self._cached_processes: list[dict[str, Any]] = []

    # ---- 预热 -------------------------------------------------------------
    def warm_up(self) -> None:
        """建立初始基线，避免第一次推送全是 0。"""
        self.machine = collect_machine_info()
        self.logical_cores = max(1, _safe_int(self.machine.get("cpu_cores_logical"), 1))

        # 第一次调用 cpu_percent 只用于初始化内部基线。
        try:
            psutil.cpu_percent(interval=None)
            psutil.cpu_percent(interval=None, percpu=True)
        except Exception:
            logger.debug("CPU 基线初始化失败", exc_info=True)

        # 网卡计数器基线交给独立采样器维护。
        try:
            self.net_sampler.warm_up()
        except Exception:
            logger.debug("网卡基线初始化失败", exc_info=True)

        # 初始化进程 CPU 时间基线。
        try:
            self._collect_processes(time.monotonic())
        except Exception:
            logger.debug("进程基线初始化失败", exc_info=True)

    # ---- 各分项采集 -------------------------------------------------------
    def _collect_cpu(self) -> dict[str, Any]:
        cpu: dict[str, Any] = {
            "percent": 0.0,
            "per_core": [],
            "physical_cores": _safe_int(self.machine.get("cpu_cores_physical")),
            "logical_cores": self.logical_cores,
            "frequency_mhz": None,
            "temperature": {
                "available": False,
                "current": None,
                "sensors": [],
                "reason": "尚未读取",
            },
        }

        try:
            cpu["percent"] = _round(psutil.cpu_percent(interval=None), 1)
        except Exception:
            logger.debug("读取 CPU 总使用率失败", exc_info=True)

        try:
            cpu["per_core"] = [
                _round(value, 1)
                for value in (psutil.cpu_percent(interval=None, percpu=True) or [])
            ]
        except Exception:
            logger.debug("读取每核心使用率失败", exc_info=True)
            cpu["per_core"] = [0.0] * self.logical_cores

        try:
            freq = psutil.cpu_freq()
            if freq:
                cpu["frequency_mhz"] = _round(freq.current, 0)
        except Exception:
            logger.debug("读取 CPU 频率失败", exc_info=True)

        try:
            cpu["temperature"] = collect_cpu_temperature()
        except Exception:
            logger.debug("CPU 温度采集失败", exc_info=True)
            cpu["temperature"] = {
                "available": False,
                "current": None,
                "sensors": [],
                "reason": "温度读取异常",
            }

        return cpu

    def _collect_memory(self) -> dict[str, Any]:
        memory: dict[str, Any] = {
            "total": 0,
            "used": 0,
            "available": 0,
            "percent": 0.0,
            "swap": {"total": 0, "used": 0, "free": 0, "percent": 0.0},
        }

        try:
            vm = psutil.virtual_memory()
            memory.update(
                {
                    "total": _safe_int(vm.total),
                    "used": _safe_int(vm.used),
                    "available": _safe_int(vm.available),
                    "percent": _round(vm.percent, 1),
                }
            )
        except Exception:
            logger.debug("读取内存失败", exc_info=True)

        try:
            swap = psutil.swap_memory()
            memory["swap"] = {
                "total": _safe_int(swap.total),
                "used": _safe_int(swap.used),
                "free": _safe_int(swap.free),
                "percent": _round(swap.percent, 1),
            }
        except Exception:
            logger.debug("读取 Swap 失败", exc_info=True)

        return memory

    def _collect_network(self, now: float) -> dict[str, Any]:
        """
        采集每张网卡的实时上下行速度与累计流量。

        具体计算已拆分到独立模块 net_monitor.NetworkSampler，
        方便在其他项目里直接 import 复用。采样器会额外给出：
        * 每张网卡的实时 / 累计流量占比（供“网卡信息面板”画占比条）
        * 链路断开、超速告警（阈值可通过环境变量预留）
        """
        return self.net_sampler.sample(now)

    def _collect_processes(self, now: float) -> list[dict[str, Any]]:
        """
        通过 CPU 时间差计算进程占用，避免 psutil.Process.cpu_percent 首次为 0。
        结果按全机 CPU 占比归一化（0~100），取前 5 名。
        """
        current: dict[int, tuple[float, float]] = {}
        rows: list[dict[str, Any]] = []

        try:
            # 不读取 create_time：Windows 上会显著增加每个进程的系统调用开销。
            process_iterator = psutil.process_iter(["pid", "name", "cpu_times"])
        except Exception:
            logger.debug("遍历进程失败", exc_info=True)
            return []

        for process in process_iterator:
            try:
                info = process.info
                pid = _safe_int(info.get("pid"))
                cpu_times = info.get("cpu_times")
                if pid <= 0 or cpu_times is None:
                    continue

                total = _safe_float(getattr(cpu_times, "user", 0)) + _safe_float(
                    getattr(cpu_times, "system", 0)
                )
                previous = self._prev_process_cpu.get(pid)

                percent = 0.0
                if previous is not None:
                    delta_time = now - previous[0]
                    if delta_time > 0:
                        percent = max(0.0, (total - previous[1]) / delta_time * 100.0)

                current[pid] = (now, total)

                # 归一化到整机 CPU 百分比，单核跑满时 8 核机器大约显示 12.5%。
                normalized = percent / self.logical_cores
                if normalized >= 0.05:
                    rows.append(
                        {
                            "pid": pid,
                            "name": str(info.get("name") or f"PID {pid}"),
                            "cpu_percent": round(normalized, 1),
                        }
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                continue

        self._prev_process_cpu = current
        rows.sort(key=lambda item: item["cpu_percent"], reverse=True)
        return rows[:5]

    def refresh_processes(self) -> None:
        """由独立后台任务调用，刷新进程缓存，避免阻塞 1 秒一次的主快照。"""
        try:
            self._cached_processes = self._collect_processes(time.monotonic())
        except Exception:
            logger.debug("进程缓存刷新失败", exc_info=True)

    # ---- 聚合快照 ---------------------------------------------------------
    def collect(self) -> dict[str, Any]:
        """采集一份完整快照。各分项已经独立容错，这里再做一层兜底。"""
        started = time.monotonic()
        now = datetime.now().astimezone()

        snapshot: dict[str, Any] = {
            "timestamp": now.isoformat(timespec="seconds"),
            "machine": self.machine or collect_machine_info(),
            "cpu": {},
            "memory": {},
            "disks": [],
            "network": {},
            "processes": [],
            "meta": {
                "sample_interval": SAMPLE_INTERVAL,
                "process_interval": PROCESS_INTERVAL,
            },
        }

        try:
            snapshot["cpu"] = self._collect_cpu()
        except Exception:
            logger.exception("CPU 数据采集失败")
            snapshot["cpu"] = {
                "percent": 0.0,
                "per_core": [],
                "physical_cores": 0,
                "logical_cores": self.logical_cores,
                "frequency_mhz": None,
                "temperature": {"available": False, "current": None, "sensors": [], "reason": "采集失败"},
            }

        try:
            snapshot["memory"] = self._collect_memory()
        except Exception:
            logger.exception("内存数据采集失败")

        try:
            snapshot["disks"] = collect_disks()
        except Exception:
            logger.exception("磁盘数据采集失败")

        try:
            snapshot["network"] = self._collect_network(started)
        except Exception:
            logger.exception("网络数据采集失败")
            snapshot["network"] = {
                "interfaces": [],
                "total_upload_speed": 0,
                "total_download_speed": 0,
                "total_bytes_sent": 0,
                "total_bytes_recv": 0,
                "physical_count": 0,
                "down_count": 0,
                "alerts": [],
            }

        # 流量审计数据：默认关闭时只返回状态；开启后附带最近更新的 flow 列表。
        # 该调用内部只做字典复制与排序，不会阻塞 1 秒一次的主快照。
        try:
            snapshot["traffic_audit"] = AUDIT.snapshot()
        except Exception:
            logger.exception("流量审计数据采集失败")
            snapshot["traffic_audit"] = {
                "available": False,
                "enabled": False,
                "running": False,
                "error": "流量审计模块异常",
                "message": "流量审计模块异常",
                "flows": [],
                "stats": {},
                "online_clients": {
                    "count": 0,
                    "local_count": 0,
                    "total_count": 0,
                    "clients": [],
                    "updated_at": 0,
                },
            }

        # 进程列表由独立任务刷新，这里只读取缓存，保证主快照保持低延迟。
        snapshot["processes"] = list(self._cached_processes)

        try:
            boot_time = _safe_float(self.machine.get("boot_time"))
            snapshot["uptime"] = max(0, int(time.time() - boot_time)) if boot_time else 0
        except Exception:
            snapshot["uptime"] = 0

        snapshot["meta"]["sample_ms"] = round((time.monotonic() - started) * 1000, 1)
        snapshot["meta"]["collected_at"] = time.time()
        return snapshot


# ---------------------------------------------------------------------------
# WebSocket 广播中心
# ---------------------------------------------------------------------------

class MonitorHub:
    """维护最新快照，并向所有 WebSocket 客户端广播。"""

    def __init__(self) -> None:
        self.collector = SystemCollector()
        self.latest: dict[str, Any] | None = None
        self.clients: dict[WebSocket, asyncio.Queue[str]] = {}
        self._task: asyncio.Task[None] | None = None
        self._process_task: asyncio.Task[None] | None = None
        self._error_logged_at = 0.0

    async def start(self) -> None:
        await asyncio.to_thread(self.collector.warm_up)
        self._task = asyncio.create_task(self._run(), name="monitor-sampler")
        self._process_task = asyncio.create_task(
            self._process_loop(), name="monitor-process-sampler"
        )
        logger.info(
            "监控采集任务已启动，快照间隔 %.1fs，进程刷新间隔 %.1fs",
            SAMPLE_INTERVAL,
            PROCESS_INTERVAL,
        )

    async def stop(self) -> None:
        for task in (self._task, self._process_task):
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        self._task = None
        self._process_task = None
        for websocket in list(self.clients):
            with contextlib.suppress(Exception):
                await websocket.close()
        self.clients.clear()
        logger.info("监控服务已停止")

    async def _run(self) -> None:
        # 给 CPU/网卡计数器一个完整的初始时间窗口。
        try:
            await asyncio.sleep(min(1.0, SAMPLE_INTERVAL))
            while True:
                cycle_started = time.monotonic()
                try:
                    snapshot = await asyncio.to_thread(self.collector.collect)
                    self.latest = snapshot
                    self._broadcast(snapshot)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    # 极端情况下整次采集失败：记录日志但保持服务运行。
                    now = time.monotonic()
                    if now - self._error_logged_at > 30:
                        logger.exception("整次采样失败，服务将继续运行")
                        self._error_logged_at = now

                delay = max(0.15, SAMPLE_INTERVAL - (time.monotonic() - cycle_started))
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            logger.debug("采样任务被取消")
            raise

    async def _process_loop(self) -> None:
        """独立刷新 TOP5 进程；Windows 上遍历进程较慢，不适合放进主快照。"""
        try:
            # 稍等片刻后先做一次刷新，让第一帧快照尽量带上进程数据。
            await asyncio.sleep(0.25)
            while True:
                cycle_started = time.monotonic()
                try:
                    await asyncio.to_thread(self.collector.refresh_processes)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.debug("进程采样任务异常", exc_info=True)

                delay = max(0.5, PROCESS_INTERVAL - (time.monotonic() - cycle_started))
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            logger.debug("进程采样任务被取消")
            raise

    def _broadcast(self, snapshot: dict[str, Any]) -> None:
        if not self.clients:
            return
        payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
        for queue in list(self.clients.values()):
            try:
                if queue.full():
                    # 客户端消费太慢时丢弃旧帧，始终保留最新数据，避免延迟堆积。
                    with contextlib.suppress(asyncio.QueueEmpty):
                        queue.get_nowait()
                queue.put_nowait(payload)
            except Exception:
                continue

    async def connect(self, websocket: WebSocket) -> asyncio.Queue[str]:
        await websocket.accept()
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=2)
        self.clients[websocket] = queue
        logger.info("监控客户端已连接，当前连接数：%d", len(self.clients))

        if self.latest is not None:
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(
                    json.dumps(self.latest, ensure_ascii=False, separators=(",", ":"))
                )
        return queue

    async def disconnect(self, websocket: WebSocket) -> None:
        if self.clients.pop(websocket, None) is not None:
            logger.info("监控客户端已断开，当前连接数：%d", len(self.clients))


async def _sender_loop(websocket: WebSocket, queue: asyncio.Queue[str]) -> None:
    """每个连接独立发送，避免慢客户端阻塞其他客户端。"""
    try:
        while True:
            payload = await queue.get()
            await websocket.send_text(payload)
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.debug("WebSocket 发送结束", exc_info=True)
    finally:
        with contextlib.suppress(Exception):
            await websocket.close()


hub = MonitorHub()


# ---------------------------------------------------------------------------
# FastAPI 应用
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_app: FastAPI):
    await hub.start()
    try:
        yield
    finally:
        await hub.stop()
        # 停止抓包线程，避免 uvicorn 退出后残留 snaplen 线程。
        with contextlib.suppress(Exception):
            await asyncio.to_thread(AUDIT.stop)


app = FastAPI(title=APP_TITLE, lifespan=lifespan)

# 前端静态资源：优先使用本目录下的 static/（离线可用），
# 如果 static 目录不存在，页面里的 <script onerror> 会自动回退到 CDN。
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    """返回内嵌的监控面板页面。"""
    return HTMLResponse(INDEX_HTML)


@app.get("/healthz")
async def healthz() -> JSONResponse:
    """简单的健康检查，也方便确认服务是否已经产生第一帧数据。"""
    return JSONResponse(
        {
            "ok": True,
            "has_data": hub.latest is not None,
            "clients": len(hub.clients),
            "uptime": hub.latest.get("uptime") if hub.latest else 0,
        }
    )


@app.get("/api/snapshot")
async def snapshot() -> JSONResponse:
    """调试用快照接口；前端实时数据仍然只走 WebSocket。"""
    if hub.latest is None:
        return JSONResponse({"ok": False, "message": "数据尚未就绪"}, status_code=503)
    return JSONResponse(hub.latest)


# ---------------------------------------------------------------------------
# 流量审计控制接口（前端开关 / 调整条数 / 清空）
# ---------------------------------------------------------------------------
# 抓包是 CPU 密集型且有权限要求，因此默认关闭，必须由用户显式开启。
# 数据本身仍然通过原有 WebSocket 通道推送，不新增轮询。

@app.get("/api/audit/status")
async def audit_status() -> JSONResponse:
    """返回当前抓包状态（是否运行、错误原因、统计信息）。"""
    return JSONResponse(AUDIT.status())


@app.post("/api/audit/start")
async def audit_start(iface: str | None = None, max_logs: int | None = None) -> JSONResponse:
    """
    开启抓包。

    查询参数：
    * iface     指定网卡名，省略表示全部网卡；
    * max_logs  前端最多展示的 flow 条数（50~5000）。

    失败不会返回 500，而是返回 running=false + error，前端可以直接展示
    “需要 root / Npcap”等可读提示。
    """
    return JSONResponse(await asyncio.to_thread(AUDIT.start, iface, max_logs))


@app.post("/api/audit/stop")
async def audit_stop() -> JSONResponse:
    """关闭抓包，保留已采集的 flow 供页面查看。"""
    return JSONResponse(await asyncio.to_thread(AUDIT.stop))


@app.post("/api/audit/clear")
async def audit_clear() -> JSONResponse:
    """清空 flow 与统计。"""
    return JSONResponse(await asyncio.to_thread(AUDIT.clear))


@app.post("/api/audit/config")
async def audit_config(
    max_logs: int | None = None,
    max_flows: int | None = None,
    window: float | None = None,
) -> JSONResponse:
    """在线调整最大展示条数、最大活跃 flow 数、快照回看窗口。"""
    return JSONResponse(
        await asyncio.to_thread(AUDIT.configure, max_logs, max_flows, window)
    )


@app.post("/api/audit/reload-sites")
async def audit_reload_sites() -> JSONResponse:
    """手动重新加载 site_map.json；janitor 也会自动检测文件变化。"""
    return JSONResponse(await asyncio.to_thread(AUDIT.reload_site_map))


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    queue = await hub.connect(websocket)
    sender_task = asyncio.create_task(_sender_loop(websocket, queue))
    try:
        # 前端不需要发送消息；保持接收循环用于感知断开和接收心跳/关闭帧。
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.debug("WebSocket 接收结束", exc_info=True)
    finally:
        sender_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await sender_task
        await hub.disconnect(websocket)


INDEX_HTML = r"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta id="colorSchemeMeta" name="color-scheme" content="dark">
<meta id="themeColorMeta" name="theme-color" content="#050910">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23070d18'/%3E%3Cpath d='M12 44l10-12 8 7 12-18 10 9' fill='none' stroke='%2322d3ee' stroke-width='4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<title>本机系统监控面板</title>

<!-- 前端资源优先加载 static/ 本地文件，断网 / 内网环境也能正常显示。
     本地文件缺失时通过 onerror 自动回退到 CDN。 -->
<script src="/static/tailwind.js" onerror="this.onerror=null;this.src='https://cdn.tailwindcss.com'"></script>
<script src="/static/chart.umd.js" onerror="this.onerror=null;this.src='https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js'"></script>
<script>
  if (window.tailwind) {
    tailwind.config = {
      theme: {
        extend: {
          fontFamily: {
            sans: ['"Segoe UI"', '"PingFang SC"', '"Microsoft YaHei"', 'system-ui', 'sans-serif'],
            mono: ['"Cascadia Code"', '"SFMono-Regular"', 'Consolas', 'monospace']
          }
        }
      }
    };
  }
</script>
<script>
  // 在首屏绘制前应用主题，避免刷新时出现黑白闪烁。
  (() => {
    try {
      const saved = localStorage.getItem("system-monitor-theme");
      const theme = (saved === "light" || saved === "dark")
        ? saved
        : (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
      document.documentElement.dataset.theme = theme;
      document.documentElement.style.colorScheme = theme;
    } catch (_error) {
      document.documentElement.dataset.theme = "dark";
    }
  })();
</script>
<style>
  :root {
    --bg: #050910;
    --panel: rgba(11, 18, 32, .88);
    --panel-strong: rgba(13, 22, 39, .96);
    --line: rgba(148, 163, 184, .13);
    --line-strong: rgba(148, 163, 184, .22);
    --text: #e7eef9;
    --muted: #8ba0b7;
    --dim: #5f748b;
    --cyan: #22d3ee;
    --blue: #38bdf8;
    --violet: #a78bfa;
    --ok: #34d399;
    --warn: #fbbf24;
    --danger: #f87171;
  }

  html[data-theme="light"] {
    --bg: #eef3fa;
    --panel: rgba(255, 255, 255, .82);
    --panel-strong: rgba(255, 255, 255, .96);
    --line: rgba(15, 23, 42, .1);
    --line-strong: rgba(15, 23, 42, .18);
    --text: #0f1c2e;
    --muted: #52657c;
    --dim: #7b8da1;
    --cyan: #0891b2;
    --blue: #0284c7;
    --violet: #7c3aed;
    --ok: #059669;
    --warn: #b45309;
    --danger: #dc2626;
  }

  * { box-sizing: border-box; }

  html { scroll-behavior: smooth; }

  body {
    min-height: 100vh;
    margin: 0;
    overflow-x: hidden;
    /* 右侧滚动条会占用视口宽度，这里在左侧补等宽留白，
       使内容相对整个窗口左右对称（兼容不支持 scrollbar-gutter 的浏览器）。 */
    padding-left: calc(100vw - 100%);
    color: var(--text);
    background:
      radial-gradient(900px 520px at 8% -10%, rgba(14, 165, 233, .14), transparent 62%),
      radial-gradient(800px 540px at 96% 2%, rgba(139, 92, 246, .12), transparent 58%),
      radial-gradient(900px 600px at 50% 112%, rgba(6, 182, 212, .07), transparent 60%),
      var(--bg);
    font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
  }

  body::before {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background-image:
      linear-gradient(rgba(148, 163, 184, .035) 1px, transparent 1px),
      linear-gradient(90deg, rgba(148, 163, 184, .035) 1px, transparent 1px);
    background-size: 44px 44px;
    mask-image: radial-gradient(ellipse at 50% 20%, black 20%, transparent 78%);
    -webkit-mask-image: radial-gradient(ellipse at 50% 20%, black 20%, transparent 78%);
  }

  ::selection { background: rgba(34, 211, 238, .25); }

  /* 统一页面左右留白：宽屏不贴边，窄屏不挤压，窗口出现滚动条时两侧仍然对称。 */
  .page-shell {
    position: relative;
    z-index: 10;
    width: 100%;
    max-width: 1680px;
    margin-inline: auto;
    padding-inline: clamp(14px, 3.4vw, 44px);
    padding-top: clamp(14px, 1.5vw, 22px);
    padding-bottom: 32px;
  }
  .page-shell > * { min-width: 0; }

  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb {
    background: rgba(100, 116, 139, .35);
    border-radius: 999px;
  }
  ::-webkit-scrollbar-thumb:hover { background: rgba(100, 116, 139, .55); }

  .panel, .card, .kpi-card {
    position: relative;
    background: linear-gradient(180deg, var(--panel-strong), var(--panel));
    border: 1px solid var(--line);
    border-radius: 18px;
    box-shadow:
      0 18px 50px -28px rgba(0, 0, 0, .9),
      inset 0 1px 0 rgba(255, 255, 255, .035);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
  }

  .panel { overflow: hidden; }
  .card { padding: 18px 20px; overflow: hidden; min-width: 0; }

  .card::before, .kpi-card::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    right: 0;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(56, 189, 248, .34), transparent);
    opacity: .55;
    pointer-events: none;
  }

  .kpi-card {
    padding: 17px 18px;
    overflow: hidden;
    transition: border-color .25s ease, box-shadow .25s ease;
  }

  .kpi-card[data-state="ok"] {
    border-color: rgba(52, 211, 153, .22);
    box-shadow: 0 18px 50px -30px rgba(0, 0, 0, .95), inset 0 1px 0 rgba(255, 255, 255, .035);
  }
  .kpi-card[data-state="warn"] {
    border-color: rgba(251, 191, 36, .38);
    box-shadow: 0 0 34px -18px rgba(251, 191, 36, .55), inset 0 1px 0 rgba(255, 255, 255, .035);
  }
  .kpi-card[data-state="danger"] {
    border-color: rgba(248, 113, 113, .55);
    box-shadow: 0 0 40px -16px rgba(248, 113, 113, .58), inset 0 1px 0 rgba(255, 255, 255, .035);
  }
  .kpi-card[data-state="idle"] {
    border-color: var(--line);
  }

  .card-title {
    display: flex;
    align-items: center;
    gap: 9px;
    font-size: 14px;
    font-weight: 650;
    letter-spacing: .04em;
    color: #dce7f5;
  }

  .card-title .accent {
    width: 4px;
    height: 16px;
    border-radius: 999px;
    background: linear-gradient(180deg, var(--cyan), var(--blue));
    box-shadow: 0 0 12px rgba(34, 211, 238, .5);
  }

  .kpi-label {
    margin: 0;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: .13em;
    text-transform: uppercase;
    color: var(--muted);
  }

  .kpi-value {
    margin-top: 4px;
    font-size: 31px;
    line-height: 1.12;
    font-weight: 720;
    letter-spacing: -.03em;
    font-variant-numeric: tabular-nums;
    color: var(--text);
  }

  .kpi-value .unit {
    margin-left: 2px;
    font-size: 14px;
    font-weight: 600;
    color: var(--muted);
    letter-spacing: 0;
  }

  .kpi-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-top: 10px;
    font-size: 11px;
    color: var(--muted);
  }

  .icon-box {
    display: grid;
    place-items: center;
    width: 36px;
    height: 36px;
    flex: 0 0 auto;
    border: 1px solid rgba(56, 189, 248, .18);
    border-radius: 11px;
    color: var(--cyan);
    background: rgba(34, 211, 238, .055);
  }

  .meter {
    position: relative;
    height: 6px;
    overflow: hidden;
    border-radius: 999px;
    background: rgba(148, 163, 184, .12);
  }

  .meter > i {
    display: block;
    width: 0;
    height: 100%;
    border-radius: inherit;
    background: linear-gradient(90deg, #059669, var(--ok));
    transition: width .45s cubic-bezier(.2, .8, .2, 1), background .3s ease, box-shadow .3s ease;
  }
  .meter > i.warn {
    background: linear-gradient(90deg, #d97706, var(--warn));
    box-shadow: 0 0 10px rgba(251, 191, 36, .4);
  }
  .meter > i.danger {
    background: linear-gradient(90deg, #dc2626, var(--danger));
    box-shadow: 0 0 12px rgba(248, 113, 113, .5);
  }
  .meter.thin { height: 4px; }
  .meter.tall { height: 8px; }

  .tone-ok { color: var(--ok) !important; }
  .tone-warn { color: var(--warn) !important; }
  .tone-danger { color: var(--danger) !important; }
  .tone-idle { color: var(--muted) !important; }

  .state-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 9px;
    border: 1px solid var(--line);
    border-radius: 999px;
    font-size: 10px;
    font-weight: 650;
    letter-spacing: .08em;
    white-space: nowrap;
    color: var(--muted);
    background: rgba(148, 163, 184, .06);
  }
  .state-badge::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 999px;
    background: currentColor;
    box-shadow: 0 0 8px currentColor;
  }
  .state-badge.ok { color: var(--ok); border-color: rgba(52, 211, 153, .25); background: rgba(52, 211, 153, .07); }
  .state-badge.warn { color: var(--warn); border-color: rgba(251, 191, 36, .3); background: rgba(251, 191, 36, .08); }
  .state-badge.danger { color: var(--danger); border-color: rgba(248, 113, 113, .35); background: rgba(248, 113, 113, .09); }
  .state-badge.idle { color: var(--muted); }

  .conn-badge {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 7px 11px;
    border-radius: 10px;
    border: 1px solid var(--line);
    font-size: 11px;
    font-weight: 600;
    color: var(--muted);
    background: rgba(148, 163, 184, .055);
    white-space: nowrap;
  }
  .conn-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: var(--warn);
    box-shadow: 0 0 8px currentColor;
  }
  .conn-badge.live { color: var(--ok); border-color: rgba(52, 211, 153, .28); background: rgba(52, 211, 153, .07); }
  .conn-badge.live .conn-dot { background: var(--ok); animation: pulse-live 1.8s ease-out infinite; }
  .conn-badge.offline { color: var(--danger); border-color: rgba(248, 113, 113, .3); background: rgba(248, 113, 113, .07); }
  .conn-badge.offline .conn-dot { background: var(--danger); }
  @keyframes pulse-live {
    0% { box-shadow: 0 0 0 0 rgba(52, 211, 153, .5); }
    70% { box-shadow: 0 0 0 6px rgba(52, 211, 153, 0); }
    100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0); }
  }

  .clock-text {
    font-family: "Cascadia Code", "SFMono-Regular", Consolas, monospace;
    font-size: 23px;
    font-weight: 650;
    line-height: 1;
    letter-spacing: .06em;
    font-variant-numeric: tabular-nums;
    color: #f0f7ff;
    text-shadow: 0 0 20px rgba(56, 189, 248, .22);
  }

  .soft-label {
    font-size: 10px;
    font-weight: 600;
    letter-spacing: .12em;
    text-transform: uppercase;
    color: var(--dim);
  }

  .info-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 14px;
    padding: 7px 0;
    border-bottom: 1px dashed rgba(148, 163, 184, .09);
    font-size: 12px;
  }
  .info-row:last-child { border-bottom: 0; }
  .info-row .k { flex: 0 0 auto; color: var(--muted); }
  .info-row .v { min-width: 0; text-align: right; color: #dbe7f5; word-break: break-word; }

  .iface-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 0;
    border-bottom: 1px dashed rgba(148, 163, 184, .09);
  }
  .iface-item:last-child { border-bottom: 0; }
  .iface-dot {
    width: 7px;
    height: 7px;
    flex: 0 0 auto;
    border-radius: 999px;
    background: var(--dim);
  }
  .iface-dot.up { background: var(--ok); box-shadow: 0 0 7px rgba(52, 211, 153, .65); }

  .chart-wrap { position: relative; width: 100%; }
  .chart-wrap canvas { width: 100% !important; height: 100% !important; }

  .core-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(72px, 1fr));
    gap: 7px;
    max-height: 142px;
    min-height: 142px;
    overflow-y: auto;
    padding-right: 4px;
  }

  .core-chip {
    padding: 7px 8px 8px;
    border: 1px solid rgba(148, 163, 184, .09);
    border-radius: 10px;
    background: rgba(148, 163, 184, .035);
  }
  .core-chip .core-top {
    display: flex;
    justify-content: space-between;
    gap: 4px;
    margin-bottom: 6px;
    font-size: 10px;
    color: var(--muted);
  }
  .core-chip .core-val { font-family: "Cascadia Code", Consolas, monospace; color: #cbd5e1; }
  .core-chip .meter { height: 4px; }

  .disk-item {
    padding: 11px 0;
    border-bottom: 1px dashed rgba(148, 163, 184, .1);
  }
  .disk-item:last-child { border-bottom: 0; }
  .disk-name {
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 13px;
    font-weight: 650;
    color: #e3edf9;
  }

  .net-tag {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: 6px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: .04em;
    color: var(--ok);
    background: rgba(52, 211, 153, .08);
    border: 1px solid rgba(52, 211, 153, .16);
  }
  .net-tag.down { color: var(--dim); background: rgba(148, 163, 184, .05); border-color: var(--line); }

  .net-stat {
    min-width: 0;
    padding: 10px 12px;
    border: 1px solid rgba(148, 163, 184, .09);
    border-radius: 12px;
    background: rgba(148, 163, 184, .035);
  }
  .net-stat .num {
    margin-top: 3px;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 17px;
    font-weight: 650;
    font-variant-numeric: tabular-nums;
    color: #dff6ff;
  }

  .proc-head, .proc-row {
    display: grid;
    grid-template-columns: 34px minmax(0, 1fr) 76px 150px;
    align-items: center;
    gap: 10px;
  }
  .proc-head {
    padding: 0 8px 8px;
    font-size: 10px;
    letter-spacing: .12em;
    text-transform: uppercase;
    color: var(--dim);
    border-bottom: 1px solid var(--line);
  }
  .proc-row {
    padding: 10px 8px;
    border-bottom: 1px dashed rgba(148, 163, 184, .09);
    transition: background .15s ease;
  }
  .proc-row:last-child { border-bottom: 0; }
  .proc-row:hover { background: rgba(56, 189, 248, .045); }
  .proc-rank {
    display: grid;
    place-items: center;
    width: 24px;
    height: 24px;
    border-radius: 8px;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 11px;
    font-weight: 700;
    color: var(--blue);
    background: rgba(56, 189, 248, .08);
    border: 1px solid rgba(56, 189, 248, .14);
  }
  .proc-name {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
    color: #dce7f5;
  }
  .proc-pid {
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 11px;
    color: var(--muted);
  }
  .proc-meter { display: flex; align-items: center; gap: 8px; }
  .proc-meter .meter { flex: 1; }
  .proc-meter .pct {
    width: 48px;
    text-align: right;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 11px;
    color: #dbe7f5;
  }

  .field-label {
    display: block;
    margin-bottom: 5px;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: .1em;
    text-transform: uppercase;
    color: var(--muted);
  }

  .field {
    width: 100%;
    padding: 8px 10px;
    border: 1px solid var(--line-strong);
    border-radius: 9px;
    outline: none;
    color: var(--text);
    background: rgba(5, 9, 16, .7);
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 13px;
    transition: border-color .2s ease, box-shadow .2s ease;
  }
  .field:focus {
    border-color: rgba(34, 211, 238, .55);
    box-shadow: 0 0 0 3px rgba(34, 211, 238, .09);
  }

  .select-field {
    padding: 6px 30px 6px 10px;
    border: 1px solid var(--line);
    border-radius: 9px;
    outline: none;
    color: #dbe7f5;
    background: #0a1220;
    font-size: 11px;
    cursor: pointer;
  }
  .select-field:focus { border-color: rgba(34, 211, 238, .5); }

  .ghost-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 7px 10px;
    border: 1px solid var(--line);
    border-radius: 9px;
    color: var(--muted);
    background: rgba(148, 163, 184, .04);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: color .2s, border-color .2s, background .2s;
  }
  .ghost-btn:hover {
    color: #e2e8f0;
    border-color: var(--line-strong);
    background: rgba(148, 163, 184, .08);
  }

  .tiny-note { font-size: 10px; color: var(--dim); }

  .scroll-area { overflow-y: auto; }
  .scroll-area::-webkit-scrollbar { width: 5px; }

  .chart-warning {
    display: none;
    margin-bottom: 8px;
    padding: 8px 10px;
    border: 1px solid rgba(251, 191, 36, .3);
    border-radius: 9px;
    color: var(--warn);
    background: rgba(251, 191, 36, .07);
    font-size: 11px;
  }
  .chart-warning.show { display: block; }

  .fade-in { animation: fade-in .35s ease both; }
  @keyframes fade-in {
    from { opacity: 0; transform: translateY(4px); }
    to { opacity: 1; transform: translateY(0); }
  }

  /* ---------------------------------------------------------------------
     新增：网卡信息面板 / 流量审计表格 / 开关
     --------------------------------------------------------------------- */
  .iface-card-item {
    padding: 10px 0 11px;
    border-bottom: 1px dashed rgba(148, 163, 184, .09);
  }
  .iface-card-item:last-child { border-bottom: 0; }
  .iface-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .iface-card-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 12px;
    font-weight: 650;
    color: #e3edf9;
  }
  .iface-card-sub {
    margin-top: 3px;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 9px;
    line-height: 1.5;
    color: var(--dim);
    word-break: break-all;
  }
  .iface-card-stats {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
    margin-top: 7px;
    font-size: 10px;
  }
  .iface-share-track {
    height: 4px;
    overflow: hidden;
    margin-top: 6px;
    border-radius: 999px;
    background: rgba(148, 163, 184, .12);
  }
  .iface-share-track > i {
    display: block;
    width: 0;
    height: 100%;
    border-radius: inherit;
    background: linear-gradient(90deg, var(--cyan), var(--blue));
    transition: width .4s ease;
  }
  .iface-share-track > i.up {
    background: linear-gradient(90deg, #d97706, var(--warn));
  }

  /* 抓包开关 */
  .switch {
    position: relative;
    display: inline-flex;
    flex: 0 0 auto;
    width: 40px;
    height: 22px;
  }
  .switch input {
    position: absolute;
    width: 0;
    height: 0;
    opacity: 0;
  }
  .switch-slider {
    position: absolute;
    inset: 0;
    cursor: pointer;
    border: 1px solid var(--line-strong);
    border-radius: 999px;
    background: rgba(148, 163, 184, .2);
    transition: background .2s ease, border-color .2s ease;
  }
  .switch-slider::before {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: #cbd5e1;
    transition: transform .2s ease, background .2s ease;
  }
  .switch input:checked + .switch-slider {
    background: rgba(34, 211, 238, .3);
    border-color: rgba(34, 211, 238, .55);
  }
  .switch input:checked + .switch-slider::before {
    transform: translateX(18px);
    background: var(--cyan);
    box-shadow: 0 0 8px rgba(34, 211, 238, .7);
  }
  .switch input:disabled + .switch-slider {
    cursor: not-allowed;
    opacity: .45;
  }

  /* 审计过滤 chip */
  .chip {
    padding: 4px 9px;
    border: 1px solid var(--line);
    border-radius: 999px;
    background: rgba(148, 163, 184, .045);
    color: var(--muted);
    font-size: 10px;
    font-weight: 650;
    cursor: pointer;
    transition: color .2s ease, border-color .2s ease, background .2s ease;
  }
  .chip:hover { color: var(--text); border-color: var(--line-strong); }
  .chip.active {
    color: var(--cyan);
    border-color: rgba(34, 211, 238, .38);
    background: rgba(34, 211, 238, .08);
  }

  /* 五元组审计表格 */
  .audit-scroll { overflow-x: auto; }
  .audit-head, .audit-row {
    display: grid;
    grid-template-columns:
      62px 72px minmax(92px, 1fr) 42px
      minmax(120px, 1.25fr) minmax(120px, 1.25fr)
      minmax(96px, 1fr) 76px minmax(145px, 1.6fr);
    gap: 8px;
    align-items: center;
    min-width: 1000px;
  }
  .audit-head {
    min-height: 30px;
    padding: 0 8px 7px;
    border-bottom: 1px solid var(--line);
    font-size: 10px;
    letter-spacing: .1em;
    text-transform: uppercase;
    color: var(--dim);
  }
  .audit-row {
    height: 50px;
    padding: 8px;
    overflow: hidden;
    border-bottom: 1px dashed rgba(148, 163, 184, .08);
    border-left: 2px solid transparent;
    font-size: 11px;
    transition: background .15s ease;
  }
  .audit-row:hover { background: rgba(56, 189, 248, .04); }
  .audit-row.proxy {
    border-left-color: rgba(251, 146, 60, .65);
    background: rgba(251, 146, 60, .03);
  }
  .audit-row.local { border-left-color: rgba(56, 189, 248, .4); }
  .audit-row.other { border-left-color: rgba(148, 163, 184, .35); }
  .audit-list {
    height: 372px;
    min-height: 372px;
    max-height: none;
    overscroll-behavior: contain;
  }
  .audit-list > .audit-empty {
    display: flex;
    align-items: center;
    justify-content: center;
    height: 100%;
    min-height: 100%;
    padding: 0 16px;
  }
  .audit-empty {
    padding: 28px 12px;
    text-align: center;
    font-size: 11px;
    color: var(--dim);
  }
  .audit-tag {
    display: inline-flex;
    align-items: center;
    padding: 2px 6px;
    border-radius: 5px;
    font-size: 9px;
    font-weight: 750;
    letter-spacing: .03em;
    white-space: nowrap;
  }
  .audit-tag.proxy {
    color: #fb923c;
    background: rgba(251, 146, 60, .1);
    border: 1px solid rgba(251, 146, 60, .26);
  }
  .audit-tag.local {
    color: var(--blue);
    background: rgba(56, 189, 248, .08);
    border: 1px solid rgba(56, 189, 248, .16);
  }
  .audit-tag.other {
    color: var(--muted);
    background: rgba(148, 163, 184, .07);
    border: 1px solid var(--line);
  }
  .audit-mono {
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 10px;
    color: #cbd5e1;
    word-break: break-all;
  }
  .audit-desc {
    display: -webkit-box;
    overflow: hidden;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    font-size: 10px;
    line-height: 1.5;
    color: var(--muted);
    word-break: break-all;
  }
  .audit-process {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 11px;
    color: var(--text);
  }
  .audit-sub { font-size: 9px; color: var(--dim); }

  /* 访问站点：识别成功用绿色圆角方框，未知站点用灰色方框 */
  .audit-site-tag {
    display: inline-flex;
    align-items: center;
    max-width: 100%;
    padding: 1px 7px;
    border-radius: 6px;
    font-size: 10px;
    font-weight: 700;
    line-height: 1.6;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--ok);
    background: rgba(52, 211, 153, .16);
    border: 1px solid rgba(52, 211, 153, .4);
    cursor: default;
  }
  .audit-site-tag.unknown {
    color: var(--muted);
    background: rgba(148, 163, 184, .08);
    border-color: var(--line);
    font-weight: 600;
  }
  .audit-domain {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* 审计卡片顶部：固定高度，避免空数据 / 有数据时上下跳动 */
  .audit-header {
    display: flex;
    flex-wrap: nowrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    min-height: 48px;
    margin-bottom: 12px;
  }
  .audit-header > div:first-child { min-width: 0; }
  .audit-subtitle {
    margin-top: 4px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 10px;
    letter-spacing: .02em;
    color: var(--dim);
  }
  .audit-header-actions {
    display: flex;
    flex-wrap: nowrap;
    align-items: center;
    gap: 8px;
    flex: 0 0 auto;
    min-height: 32px;
  }
  .audit-header-actions .select-field {
    width: 128px;
    height: 32px;
  }
  .audit-stats .net-stat { min-height: 58px; }

  /* 检索 / 筛选工具条：桌面端强制单行，窄屏横向滚动，不换行 */
  .audit-commandbar {
    display: flex;
    flex-wrap: nowrap;
    align-items: center;
    gap: 8px;
    height: 44px;
    min-height: 44px;
    margin-bottom: 8px;
    overflow-x: auto;
    overflow-y: hidden;
    scrollbar-width: none;
  }
  .audit-commandbar::-webkit-scrollbar { width: 0; height: 0; }
  .audit-cmd-left,
  .audit-cmd-right {
    display: flex;
    flex-wrap: nowrap;
    align-items: center;
    gap: 8px;
    flex: 0 0 auto;
  }
  .audit-cmd-left { min-width: 0; }
  .audit-cmd-right { margin-left: auto; }
  .audit-commandbar .select-field { height: 32px; }
  .audit-type-select { width: 108px; }
  .audit-site-select { width: 112px; }
  .audit-max-select { width: 84px; }
  .audit-commandbar .ghost-btn,
  .audit-commandbar .chip {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 32px;
    padding: 0 11px;
    white-space: nowrap;
    flex: 0 0 auto;
  }
  .audit-inline-label {
    flex: 0 0 auto;
    font-size: 10px;
    color: var(--dim);
    white-space: nowrap;
  }
  .audit-search {
    position: relative;
    display: flex;
    align-items: center;
    flex: 0 0 240px;
    width: 240px;
    min-width: 240px;
    max-width: 240px;
  }
  .audit-search svg {
    position: absolute;
    left: 10px;
    width: 13px;
    height: 13px;
    color: var(--dim);
    pointer-events: none;
  }
  .audit-search input {
    width: 100%;
    height: 32px;
    padding: 0 28px 0 30px;
    border-radius: 9px;
    border: 1px solid var(--line);
    background: rgba(148, 163, 184, .05);
    color: var(--text);
    font-size: 11px;
    outline: none;
    transition: border-color .2s ease, background .2s ease;
  }
  .audit-search input::placeholder { color: var(--dim); }
  .audit-search input::-webkit-search-cancel-button { display: none; }
  .audit-search input:focus {
    border-color: rgba(34, 211, 238, .4);
    background: rgba(34, 211, 238, .04);
  }
  .audit-search-clear {
    position: absolute;
    right: 6px;
    display: none;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border: 0;
    border-radius: 50%;
    background: rgba(148, 163, 184, .14);
    color: var(--muted);
    font-size: 12px;
    line-height: 1;
    cursor: pointer;
  }
  .audit-search-clear.show { display: inline-flex; }
  .audit-search-clear:hover { color: var(--text); }
  .audit-filter-hint {
    flex: 0 0 auto;
    width: 56px;
    text-align: right;
    font-size: 10px;
    color: var(--dim);
    font-family: "Cascadia Code", Consolas, monospace;
    white-space: nowrap;
  }
  .audit-filter-hint.match { color: var(--ok); }
  .audit-pause-hint {
    width: 92px;
    text-align: left;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* 代理在线客户端列表 */
  .client-head, .client-row {
    display: grid;
    grid-template-columns:
      minmax(120px, 1.2fr) 62px 132px 92px
      58px 82px minmax(100px, 1fr);
    gap: 8px;
    align-items: center;
    min-width: 760px;
  }
  .client-head {
    padding: 0 8px 7px;
    border-bottom: 1px solid var(--line);
    font-size: 10px;
    letter-spacing: .1em;
    text-transform: uppercase;
    color: var(--dim);
  }
  .client-row {
    padding: 8px;
    border-bottom: 1px dashed rgba(148, 163, 184, .08);
    border-left: 2px solid transparent;
    font-size: 11px;
  }
  .client-row.external { border-left-color: rgba(52, 211, 153, .5); }
  .client-row.local { border-left-color: rgba(148, 163, 184, .35); }
  .client-row:hover { background: rgba(56, 189, 248, .04); }
  .client-tag {
    display: inline-flex;
    align-items: center;
    padding: 2px 6px;
    border-radius: 5px;
    font-size: 9px;
    font-weight: 750;
    white-space: nowrap;
  }
  .client-tag.external {
    color: var(--ok);
    background: rgba(52, 211, 153, .08);
    border: 1px solid rgba(52, 211, 153, .18);
  }
  .client-tag.local {
    color: var(--muted);
    background: rgba(148, 163, 184, .07);
    border: 1px solid var(--line);
  }
  .client-scroll { overflow-x: auto; }
  .client-list { max-height: 300px; }

  /* 正在访问：自动增减的站点图标（单行横向滚动，固定高度） */
  .visit-grid {
    display: flex;
    flex-wrap: nowrap;
    gap: 12px;
    align-items: flex-start;
    height: 88px;
    min-height: 88px;
    overflow-x: auto;
    overflow-y: hidden;
    scrollbar-width: none;
  }
  .visit-grid::-webkit-scrollbar { width: 0; height: 0; }
  .visit-grid > .audit-empty {
    display: flex;
    flex: 1 0 100%;
    align-items: center;
    justify-content: center;
    height: 88px;
    min-height: 88px;
    padding: 0 12px;
  }
  .visit-item {
    flex: 0 0 76px;
    width: 76px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding: 4px 2px 2px;
    border-radius: 10px;
    transition: background .2s ease;
  }
  .visit-item:hover { background: rgba(56, 189, 248, .05); }
  .visit-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 44px;
    height: 44px;
    border-radius: 12px;
    border: 1px solid transparent;
    font-size: 20px;
    font-weight: 700;
    line-height: 1;
  }
  .visit-name {
    max-width: 76px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 10px;
    color: var(--text);
  }
  .visit-meta {
    font-size: 9px;
    color: var(--dim);
    font-family: "Cascadia Code", Consolas, monospace;
  }

  /* App / 站点时长统计 */
  .app-chart-wrap { position: relative; height: 230px; min-height: 230px; }
  .app-chart-wrap canvas {
    width: 100% !important;
    height: 100% !important;
  }
  .chart-empty {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0 18px;
    text-align: center;
    font-size: 11px;
    color: var(--dim);
  }
  .chart-empty.hide { display: none; }

  /* 站点流量 Top */
  .site-top-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
    height: 230px;
    min-height: 230px;
    overflow-y: auto;
    padding-right: 2px;
  }
  .site-top-list > .audit-empty {
    display: flex;
    flex: 1 0 100%;
    align-items: center;
    justify-content: center;
    height: 100%;
    min-height: 100%;
    padding: 0 12px;
  }
  .site-top-row {
    display: grid;
    grid-template-columns: 20px minmax(0, 1fr);
    gap: 8px;
    align-items: center;
  }
  .site-top-rank {
    text-align: center;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 10px;
    font-weight: 750;
    color: var(--dim);
  }
  .site-top-row:nth-child(1) .site-top-rank { color: var(--warn); }
  .site-top-row:nth-child(2) .site-top-rank { color: var(--cyan); }
  .site-top-row:nth-child(3) .site-top-rank { color: var(--muted); }
  .site-top-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 4px;
    font-size: 10px;
  }
  .site-top-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text);
  }
  .site-top-bytes {
    white-space: nowrap;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 9px;
    color: var(--muted);
  }
  .site-top-bar {
    height: 7px;
    border-radius: 999px;
    background: rgba(148, 163, 184, .1);
    overflow: hidden;
  }
  .site-top-bar > span {
    display: block;
    height: 100%;
    border-radius: 999px;
    background: linear-gradient(90deg, rgba(52, 211, 153, .45), var(--ok));
  }
  .audit-message {
    display: none;
    margin-bottom: 8px;
    padding: 8px 10px;
    border: 1px solid rgba(251, 191, 36, .28);
    border-radius: 9px;
    background: rgba(251, 191, 36, .07);
    color: var(--warn);
    font-size: 10px;
    line-height: 1.6;
    word-break: break-word;
  }
  .audit-message.show { display: block; }
  .audit-message.error {
    border-color: rgba(248, 113, 113, .32);
    background: rgba(248, 113, 113, .07);
    color: var(--danger);
  }
  .tone-violet { color: var(--violet) !important; }

  /* ---------------------------------------------------------------------
     日间模式：覆盖深色自定义样式与页面中用到的 Tailwind 颜色类
     --------------------------------------------------------------------- */
  html[data-theme="light"] body {
    background:
      radial-gradient(900px 520px at 8% -10%, rgba(14, 165, 233, .16), transparent 62%),
      radial-gradient(800px 540px at 96% 2%, rgba(139, 92, 246, .12), transparent 58%),
      radial-gradient(900px 600px at 50% 112%, rgba(6, 182, 212, .1), transparent 60%),
      var(--bg);
  }
  html[data-theme="light"] body::before {
    background-image:
      linear-gradient(rgba(15, 23, 42, .05) 1px, transparent 1px),
      linear-gradient(90deg, rgba(15, 23, 42, .05) 1px, transparent 1px);
  }
  html[data-theme="light"] ::selection { background: rgba(8, 145, 178, .18); }
  html[data-theme="light"] ::-webkit-scrollbar-thumb { background: rgba(71, 85, 105, .28); }
  html[data-theme="light"] ::-webkit-scrollbar-thumb:hover { background: rgba(71, 85, 105, .42); }

  html[data-theme="light"] .panel,
  html[data-theme="light"] .card,
  html[data-theme="light"] .kpi-card {
    box-shadow:
      0 18px 42px -30px rgba(15, 23, 42, .35),
      inset 0 1px 0 rgba(255, 255, 255, .9);
  }
  html[data-theme="light"] .kpi-card[data-state="ok"] {
    box-shadow: 0 18px 42px -32px rgba(5, 150, 105, .45), inset 0 1px 0 rgba(255, 255, 255, .9);
  }
  html[data-theme="light"] .kpi-card[data-state="warn"] {
    box-shadow: 0 0 32px -18px rgba(180, 83, 9, .5), inset 0 1px 0 rgba(255, 255, 255, .9);
  }
  html[data-theme="light"] .kpi-card[data-state="danger"] {
    box-shadow: 0 0 36px -16px rgba(220, 38, 38, .5), inset 0 1px 0 rgba(255, 255, 255, .9);
  }

  html[data-theme="light"] .card-title,
  html[data-theme="light"] .clock-text,
  html[data-theme="light"] .info-row .v,
  html[data-theme="light"] .core-chip .core-val,
  html[data-theme="light"] .disk-name,
  html[data-theme="light"] .net-stat .num,
  html[data-theme="light"] .proc-name,
  html[data-theme="light"] .proc-meter .pct,
  html[data-theme="light"] .select-field { color: var(--text); }
  html[data-theme="light"] .clock-text { text-shadow: none; }

  html[data-theme="light"] .field { background: rgba(255, 255, 255, .92); }
  html[data-theme="light"] .select-field { background: #fff; }

  /* 新增模块的日间配色 */
  html[data-theme="light"] .iface-card-name,
  html[data-theme="light"] .audit-process,
  html[data-theme="light"] .audit-mono { color: var(--text); }
  html[data-theme="light"] .audit-row:hover { background: rgba(2, 132, 199, .04); }
  html[data-theme="light"] .audit-row.proxy { background: rgba(124, 58, 237, .035); }
  html[data-theme="light"] .client-row:hover { background: rgba(2, 132, 199, .04); }
  html[data-theme="light"] .chip { background: rgba(15, 23, 42, .035); }
  html[data-theme="light"] .chip.active { background: rgba(8, 145, 178, .09); }
  html[data-theme="light"] .switch-slider { background: rgba(15, 23, 42, .16); }
  html[data-theme="light"] .switch input:checked + .switch-slider { background: rgba(8, 145, 178, .28); }
  html[data-theme="light"] .ghost-btn:hover {
    color: var(--text);
    background: rgba(15, 23, 42, .05);
  }
  html[data-theme="light"] .proc-row:hover { background: rgba(2, 132, 199, .045); }
  html[data-theme="light"] .core-chip,
  html[data-theme="light"] .net-stat { background-color: rgba(15, 23, 42, .035); }

  html[data-theme="light"] .text-slate-50 { color: #0f1c2e; }
  html[data-theme="light"] .text-slate-300 { color: #334155; }
  html[data-theme="light"] .text-slate-400 { color: #475569; }
  html[data-theme="light"] .text-slate-500 { color: #5b6b7f; }
  html[data-theme="light"] .text-slate-600 { color: #78899c; }
  html[data-theme="light"] .text-cyan-300 { color: #0e7490; }
  html[data-theme="light"] .text-emerald-400 { color: #059669; }
  html[data-theme="light"] .text-amber-300 { color: #b45309; }
  html[data-theme="light"] .text-red-400 { color: #dc2626; }
  html[data-theme="light"] .bg-white\/\[0\.025\],
  html[data-theme="light"] .bg-white\/\[0\.02\] { background-color: rgba(15, 23, 42, .035); }
  html[data-theme="light"] .border-white\/\[0\.06\],
  html[data-theme="light"] .border-white\/\[0\.07\] { border-color: rgba(15, 23, 42, .1); }
  html[data-theme="light"] .bg-cyan-400\/\[0\.06\] { background-color: rgba(8, 145, 178, .08); }
  html[data-theme="light"] .border-cyan-400\/20 { border-color: rgba(8, 145, 178, .25); }
  html[data-theme="light"] .bg-slate-600 { background-color: #94a3b8; }
  html[data-theme="light"] .shadow-\[0_0_30px_-12px_rgba\(34\,211\,238\,0\.6\)\] {
    box-shadow: 0 0 30px -12px rgba(8, 145, 178, .45);
  }

  @media (max-width: 640px) {
    .card { padding: 15px 14px; border-radius: 15px; }
    .kpi-card { padding: 14px; border-radius: 15px; }
    .kpi-value { font-size: 26px; }
    .clock-text { font-size: 19px; }
    .proc-head, .proc-row { grid-template-columns: 28px minmax(0, 1fr) 58px 110px; gap: 6px; }
    .proc-meter .pct { width: 42px; }
    .core-grid { max-height: 118px; }
    .audit-list { max-height: 300px; }
  }
</style>
</head>
<body>
<div class="page-shell">

  <!-- 顶部栏 -->
  <header class="panel fade-in px-4 py-4 sm:px-5">
    <div class="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
      <div class="flex items-center gap-3">
        <div class="relative grid h-11 w-11 flex-none place-items-center rounded-2xl border border-cyan-400/20 bg-cyan-400/[0.06] text-cyan-300 shadow-[0_0_30px_-12px_rgba(34,211,238,0.6)]">
          <svg viewBox="0 0 24 24" class="h-6 w-6" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M4 17.5 8 13l3 2.5 5-6 4 3"/>
            <path d="M4 20h16"/>
            <path d="M4 4h16"/>
          </svg>
          <span class="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-emerald-400 shadow-[0_0_9px_rgba(52,211,153,0.9)]"></span>
        </div>
        <div>
          <h1 class="text-[19px] font-bold tracking-wide text-slate-50 sm:text-[22px]">本机系统监控面板</h1>
          <p class="mt-0.5 flex items-center gap-2 text-[10px] font-medium uppercase tracking-[0.2em] text-slate-500">
            <span class="h-1 w-1 rounded-full bg-cyan-400"></span>
            LOCAL SYSTEM TELEMETRY
            <span class="hidden h-1 w-1 rounded-full bg-slate-600 sm:inline"></span>
            <span class="hidden sm:inline">WEBSOCKET LIVE</span>
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2.5 sm:gap-3 xl:justify-end">
        <div class="mr-auto flex items-center gap-3 rounded-xl border border-white/[0.06] bg-white/[0.025] px-3 py-2 sm:mr-0">
          <svg viewBox="0 0 24 24" class="h-5 w-5 text-slate-500" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">
            <circle cx="12" cy="12" r="8.5"></circle>
            <path d="M12 7.5V12l3 1.8" stroke-linecap="round"></path>
          </svg>
          <div>
            <div id="clock" class="clock-text">--:--:--</div>
            <div id="dateText" class="mt-1 text-[10px] text-slate-500">正在获取时间…</div>
          </div>
        </div>

        <div id="connBadge" class="conn-badge">
          <span id="connDot" class="conn-dot"></span>
          <span id="connText">正在连接</span>
        </div>

        <button id="themeBtn" type="button" class="ghost-btn" aria-label="切换到日间模式" title="切换昼夜主题">
          <svg id="themeIconMoon" viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M20.5 14.2A8.6 8.6 0 0 1 9.8 3.5 8.6 8.6 0 1 0 20.5 14.2Z"></path>
          </svg>
          <svg id="themeIconSun" viewBox="0 0 24 24" class="hidden h-4 w-4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="4.2"></circle>
            <path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.2 5.2l1.4 1.4M17.4 17.4l1.4 1.4M18.8 5.2l-1.4 1.4M6.6 17.4l-1.4 1.4"></path>
          </svg>
          <span id="themeLabel">夜间</span>
        </button>

        <button id="settingsBtn" type="button" class="ghost-btn" aria-expanded="false" aria-controls="settingsPanel">
          <svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
            <path d="M4 7h10M18 7h2M4 17h2M10 17h10" stroke-linecap="round"></path>
            <circle cx="16" cy="7" r="2"></circle>
            <circle cx="8" cy="17" r="2"></circle>
          </svg>
          阈值设置
        </button>
      </div>
    </div>

    <!-- 阈值设置面板 -->
    <div id="settingsPanel" class="mt-4 hidden border-t border-white/[0.07] pt-4">
      <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-5 lg:items-end">
        <div>
          <label for="cpuThreshold" class="field-label">CPU 红色阈值 (%)</label>
          <input id="cpuThreshold" class="field" type="number" min="50" max="100" step="1" value="85">
        </div>
        <div>
          <label for="memThreshold" class="field-label">内存红色阈值 (%)</label>
          <input id="memThreshold" class="field" type="number" min="50" max="100" step="1" value="90">
        </div>
        <div>
          <label for="netThreshold" class="field-label">网卡超速阈值 (MB/s)</label>
          <input id="netThreshold" class="field" type="number" min="0.1" max="10000" step="0.1" value="12.5">
        </div>
        <div class="text-[11px] leading-relaxed text-slate-500">
          <span class="text-emerald-400">绿色</span> 正常 ·
          <span class="text-amber-300">黄色</span> 预警（低于红色阈值 15%）·
          <span class="text-red-400">红色</span> 过载 / 网卡断开
        </div>
        <div class="flex items-center gap-2 lg:justify-end">
          <button id="resetThresholds" type="button" class="ghost-btn">恢复默认 85 / 90 / 12.5</button>
        </div>
      </div>
    </div>
  </header>

  <!-- 顶部 KPI -->
  <section class="mt-3 grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-5">
    <article id="kpiCpu" class="kpi-card fade-in" data-state="idle">
      <div class="flex items-start justify-between gap-3">
        <div class="min-w-0">
          <p class="kpi-label">CPU 使用率</p>
          <div id="cpuValue" class="kpi-value tone-idle">--<span class="unit">%</span></div>
        </div>
        <div class="icon-box">
          <svg viewBox="0 0 24 24" class="h-[18px] w-[18px]" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="7" y="7" width="10" height="10" rx="2"></rect>
            <path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"></path>
          </svg>
        </div>
      </div>
      <div class="meter mt-4"><i id="cpuBar"></i></div>
      <div class="kpi-foot">
        <span id="cpuSub">等待采样…</span>
        <span id="cpuState" class="state-badge idle">等待</span>
      </div>
    </article>

    <article id="kpiMem" class="kpi-card fade-in" data-state="idle">
      <div class="flex items-start justify-between gap-3">
        <div class="min-w-0">
          <p class="kpi-label">内存使用率</p>
          <div id="memValue" class="kpi-value tone-idle">--<span class="unit">%</span></div>
        </div>
        <div class="icon-box">
          <svg viewBox="0 0 24 24" class="h-[18px] w-[18px]" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="7" width="18" height="10" rx="2"></rect>
            <path d="M7 10v4M11 10v4M15 10v4M19 10v4M6 17v2M10 17v2M14 17v2M18 17v2"></path>
          </svg>
        </div>
      </div>
      <div class="meter mt-4"><i id="memBar"></i></div>
      <div class="kpi-foot">
        <span id="memSub">等待采样…</span>
        <span id="memState" class="state-badge idle">等待</span>
      </div>
    </article>

    <article id="kpiNet" class="kpi-card fade-in" data-state="idle">
      <div class="flex items-start justify-between gap-3">
        <div class="min-w-0">
          <p class="kpi-label">网络总吞吐</p>
          <div id="netDown" class="kpi-value tone-ok">--</div>
        </div>
        <div class="icon-box">
          <svg viewBox="0 0 24 24" class="h-[18px] w-[18px]" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 3v18M7 8l5-5 5 5M7 16l5 5 5-5"></path>
          </svg>
        </div>
      </div>
      <div class="mt-3 flex items-center justify-between gap-2 text-[11px] text-slate-500">
        <span>下载 ↓</span>
        <span>上传 ↑ <span id="netUp" class="font-mono text-slate-300">--</span></span>
      </div>
      <div class="mt-1.5 flex items-center justify-between gap-2 text-[10px] text-slate-600">
        <span>累计 ↓ <span id="netCardTotalDown" class="font-mono">--</span></span>
        <span>累计 ↑ <span id="netCardTotalUp" class="font-mono">--</span></span>
      </div>
      <div class="kpi-foot">
        <span id="netSub">全部非回环网卡</span>
        <span id="netState" class="state-badge ok">实时</span>
      </div>
    </article>

    <article id="kpiTemp" class="kpi-card fade-in" data-state="idle">
      <div class="flex items-start justify-between gap-3">
        <div class="min-w-0">
          <p class="kpi-label">CPU 温度</p>
          <div id="tempValue" class="kpi-value tone-idle">--<span class="unit">°C</span></div>
        </div>
        <div class="icon-box">
          <svg viewBox="0 0 24 24" class="h-[18px] w-[18px]" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M10 13.5V5a2 2 0 1 1 4 0v8.5a4.5 4.5 0 1 1-4 0Z"></path>
            <path d="M12 9v7"></path>
          </svg>
        </div>
      </div>
      <div class="mt-3 flex items-center justify-between gap-2 text-[11px] text-slate-500">
        <span>传感器</span>
        <span id="tempSensorCount" class="font-mono text-slate-300">--</span>
      </div>
      <div class="kpi-foot">
        <span id="tempSub">等待采样…</span>
        <span id="tempState" class="state-badge idle">等待</span>
      </div>
    </article>

    <article id="kpiClients" class="kpi-card fade-in" data-state="idle">
      <div class="flex items-start justify-between gap-3">
        <div class="min-w-0">
          <p class="kpi-label">代理在线人数</p>
          <div id="onlineClients" class="kpi-value tone-idle">0<span class="unit">人</span></div>
        </div>
        <div class="icon-box">
          <svg viewBox="0 0 24 24" class="h-[18px] w-[18px]" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="9" cy="8" r="3"></circle>
            <path d="M3.5 20a5.5 5.5 0 0 1 11 0"></path>
            <path d="M16 5.5a3 3 0 0 1 0 5.8M17.5 14.5a5 5 0 0 1 3.5 4.8"></path>
          </svg>
        </div>
      </div>
      <div class="mt-3 flex items-center justify-between gap-2 text-[11px] text-slate-500">
        <span>外部接入</span>
        <span>本机 <span id="onlineLocal" class="font-mono text-slate-300">0</span></span>
      </div>
      <div class="kpi-foot">
        <span id="onlineClientsSub">审计关闭</span>
        <span id="onlineClientsState" class="state-badge idle">关闭</span>
      </div>
    </article>
  </section>
  <main class="mt-3 grid grid-cols-1 gap-3 sm:gap-4 xl:grid-cols-12">

    <!-- CPU 图表 -->
    <section id="cpuCard" class="card fade-in xl:col-span-8">
      <div class="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div class="card-title"><span class="accent"></span>CPU 多核心负载</div>
          <p id="cpuChartMeta" class="mt-1 text-[10px] tracking-wide text-slate-500">每核心使用率 · 最近 2 分钟 · 1 秒采样</p>
        </div>
        <div class="flex items-center gap-2">
          <span id="cpuFreq" class="text-[10px] font-mono text-slate-500">-- MHz</span>
          <span id="cpuBadge" class="state-badge idle">等待数据</span>
        </div>
      </div>

      <div class="chart-warning" id="chartWarning">Chart.js 加载失败，请检查 static/chart.umd.js 是否存在，或确认 CDN 可访问；数值仍会实时更新。</div>
      <div class="grid gap-4 lg:grid-cols-[minmax(0,1fr)_300px]">
        <div>
          <div class="chart-wrap h-[228px]"><canvas id="cpuChart" aria-label="CPU 每核心使用率折线图"></canvas></div>
          <div class="mt-2 flex items-center justify-between text-[10px] text-slate-600">
            <span>0%</span>
            <span>总负载 <span id="cpuPct" class="font-mono text-slate-300">--</span></span>
            <span>100%</span>
          </div>
        </div>
        <div class="border-t border-white/[0.06] pt-3 lg:border-l lg:border-t-0 lg:pl-4 lg:pt-0">
          <div class="mb-2 flex items-center justify-between">
            <span class="soft-label">每核心占用</span>
            <span id="coreCountLabel" class="text-[10px] font-mono text-slate-500">-- 核心</span>
          </div>
          <div id="coreGrid" class="core-grid">
            <div class="text-[11px] text-slate-600">等待数据…</div>
          </div>
          <div class="mt-3 rounded-xl border border-white/[0.06] bg-white/[0.02] p-2.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-[10px] uppercase tracking-[0.12em] text-slate-500">温度详情</span>
              <span id="tempDetailState" class="text-[10px] text-slate-500">--</span>
            </div>
            <div id="tempDetail" class="mt-1.5 text-[11px] leading-relaxed text-slate-400">等待传感器数据…</div>
          </div>
        </div>
      </div>
    </section>

    <!-- 内存 -->
    <section id="memCard" class="card fade-in xl:col-span-4">
      <div class="mb-3 flex items-start justify-between gap-2">
        <div>
          <div class="card-title"><span class="accent"></span>内存 / Swap</div>
          <p class="mt-1 text-[10px] tracking-wide text-slate-500">物理内存与交换分区实时曲线</p>
        </div>
        <span id="memBadge" class="state-badge idle">等待数据</span>
      </div>

      <div class="grid grid-cols-2 gap-2.5">
        <div class="net-stat">
          <div class="soft-label">已使用</div>
          <div id="memUsed" class="num">--</div>
        </div>
        <div class="net-stat">
          <div class="soft-label">总内存</div>
          <div id="memTotal" class="num">--</div>
        </div>
      </div>

      <div class="mt-3">
        <div class="flex items-center justify-between text-[10px] text-slate-500">
          <span>内存占用</span>
          <span id="memPercent" class="font-mono text-slate-300">--</span>
        </div>
        <div class="meter tall mt-1.5"><i id="memBigBar"></i></div>
      </div>

      <div class="chart-wrap mt-3 h-[122px]"><canvas id="memChart" aria-label="内存使用率折线图"></canvas></div>

      <div class="mt-3 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
        <div class="flex items-center justify-between gap-2 text-[11px]">
          <span class="text-slate-400">Swap 使用</span>
          <span id="swapText" class="font-mono text-slate-400">--</span>
        </div>
        <div class="meter thin mt-2"><i id="swapBar"></i></div>
        <div class="mt-2 flex items-center justify-between text-[10px] text-slate-600">
          <span>可用物理内存</span>
          <span id="memAvail" class="font-mono">--</span>
        </div>
      </div>
    </section>

    <!-- 网络 -->
    <section id="netCard" class="card fade-in xl:col-span-8">
      <div class="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div class="card-title"><span class="accent"></span>网卡实时速率</div>
          <p id="netChartMeta" class="mt-1 text-[10px] tracking-wide text-slate-500">WebSocket 推送 · 曲线保留最近 2 分钟</p>
        </div>
        <div class="flex items-center gap-2">
          <label for="netSelect" class="sr-only">选择网卡</label>
          <select id="netSelect" class="select-field">
            <option value="__all__">全部网卡</option>
          </select>
        </div>
      </div>

      <div class="grid grid-cols-2 gap-2.5 sm:max-w-md">
        <div class="net-stat">
          <div class="soft-label">当前下载</div>
          <div id="netDownNow" class="num text-cyan-300">--</div>
        </div>
        <div class="net-stat">
          <div class="soft-label">当前上传</div>
          <div id="netUpNow" class="num text-amber-300">--</div>
        </div>
      </div>

      <div class="chart-wrap mt-3 h-[218px]"><canvas id="netChart" aria-label="网卡上传下载速度折线图"></canvas></div>

      <div class="mt-3 border-t border-white/[0.06] pt-2">
        <div class="mb-1 flex items-center justify-between">
          <span class="soft-label">网卡明细</span>
          <span class="text-[10px] font-mono text-slate-600">
            累计 ↓ <span id="netTotalDown">--</span> · ↑ <span id="netTotalUp">--</span>
          </span>
        </div>
        <div id="networkList" class="scroll-area max-h-[170px]">
          <div class="py-3 text-[11px] text-slate-600">等待网卡数据…</div>
        </div>
      </div>
    </section>

    <!-- 系统信息 -->
    <section class="card fade-in xl:col-span-4">
      <div class="mb-2 flex items-start justify-between gap-2">
        <div>
          <div class="card-title"><span class="accent"></span>本机配置</div>
          <p class="mt-1 text-[10px] tracking-wide text-slate-500">主机、处理器与网卡身份信息</p>
        </div>
        <span class="state-badge ok">STATIC</span>
      </div>

      <div class="mt-1">
        <div class="info-row"><span class="k">主机名</span><span id="sysHost" class="v font-mono">--</span></div>
        <div class="info-row"><span class="k">操作系统</span><span id="sysOs" class="v">--</span></div>
        <div class="info-row"><span class="k">CPU 型号</span><span id="sysCpu" class="v">--</span></div>
        <div class="info-row"><span class="k">核心数量</span><span id="sysCores" class="v">--</span></div>
        <div class="info-row"><span class="k">总内存</span><span id="sysMemory" class="v">--</span></div>
        <div class="info-row"><span class="k">总磁盘容量</span><span id="sysDisk" class="v">--</span></div>
        <div class="info-row"><span class="k">系统运行</span><span id="sysUptime" class="v">--</span></div>
        <div class="info-row"><span class="k">架构 / Python</span><span id="sysArch" class="v">--</span></div>
      </div>

      <div class="mt-3 border-t border-white/[0.06] pt-3">
        <div class="mb-1 flex items-center justify-between">
          <span class="soft-label">网卡与 MAC</span>
          <span id="ifaceCount" class="text-[10px] font-mono text-slate-600">--</span>
        </div>
        <div id="sysIfaceList" class="scroll-area max-h-[188px]">
          <div class="py-2 text-[11px] text-slate-600">等待网卡信息…</div>
        </div>
      </div>
    </section>

    <!-- 磁盘 -->
    <section class="card fade-in xl:col-span-4">
      <div class="mb-3 flex items-start justify-between gap-2">
        <div>
          <div class="card-title"><span class="accent"></span>磁盘分区</div>
          <p class="mt-1 text-[10px] tracking-wide text-slate-500">已用、剩余空间与使用率</p>
        </div>
        <div class="text-right">
          <div id="diskTotal" class="text-[11px] font-mono text-slate-300">--</div>
          <div id="diskCount" class="text-[9px] text-slate-600">-- 个分区</div>
        </div>
      </div>
      <div id="diskList" class="scroll-area max-h-[330px]">
        <div class="py-4 text-[11px] text-slate-600">正在读取分区…</div>
      </div>
    </section>

    <!-- 进程 -->
    <section class="card fade-in xl:col-span-8">
      <div class="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div class="card-title"><span class="accent"></span>CPU 占用 TOP 5</div>
          <p class="mt-1 text-[10px] tracking-wide text-slate-500">按全机 CPU 归一化 · 无法访问的进程自动跳过</p>
        </div>
        <span id="procMeta" class="text-[10px] font-mono text-slate-500">等待数据</span>
      </div>

      <div class="proc-head">
        <span>#</span>
        <span>进程名</span>
        <span>PID</span>
        <span>CPU 占比</span>
      </div>
      <div id="procList">
        <div class="py-5 text-[11px] text-slate-600">等待进程数据…</div>
      </div>
    </section>

    <!-- 网卡信息面板（自动过滤 lo 回环网卡） -->
    <section id="ifaceCard" class="card fade-in xl:col-span-4">
      <div class="mb-2 flex items-start justify-between gap-2">
        <div>
          <div class="card-title"><span class="accent"></span>网卡信息面板</div>
          <p class="mt-1 text-[10px] tracking-wide text-slate-500">自动过滤 lo 回环 · 实时速率与累计占比</p>
        </div>
        <span id="ifacePanelMeta" class="text-[10px] font-mono text-slate-500">-- 张</span>
      </div>
      <div id="ifacePanel" class="scroll-area max-h-[470px]">
        <div class="py-4 text-[11px] text-slate-600">等待网卡数据…</div>
      </div>
      <p class="mt-2 text-[10px] leading-relaxed text-slate-600">
        占比按非回环网卡的实时 / 累计流量计算；下拉框可切换单网卡曲线。
      </p>
    </section>

    <!-- 右上角分析区：正在访问 + App 时长 + 站点流量 Top，占满网卡信息面板右侧空白 -->
    <div id="analyticsPanel" class="grid grid-cols-1 gap-3 sm:gap-4 xl:col-span-8">
      <!-- 正在访问：根据最近活跃 flow 自动增减，无需人工维护 -->
      <section id="visitingCard" class="card fade-in">
        <div class="mb-2 flex flex-wrap items-start justify-between gap-2">
          <div>
            <div class="card-title"><span class="accent"></span>正在访问</div>
            <p class="mt-1 text-[10px] tracking-wide text-slate-500">
              最近 60 秒有流量的站点 / App · 出现自动新增，消失自动移除
            </p>
          </div>
          <span id="visitingMeta" class="text-[10px] font-mono text-slate-500">审计关闭</span>
        </div>
        <div id="visitingGrid" class="visit-grid">
          <div class="audit-empty">审计关闭，开启流量审计后自动展示正在访问的站点</div>
        </div>
      </section>

      <div class="grid grid-cols-1 gap-3 sm:gap-4 lg:grid-cols-2">
        <!-- App / 站点活跃时长：累计统计保存在浏览器，本地保存 -->
        <section id="appStatsCard" class="card fade-in">
          <div class="mb-2 flex flex-wrap items-start justify-between gap-2">
            <div>
              <div class="card-title"><span class="accent"></span>App / 站点时长统计</div>
              <p class="mt-1 text-[10px] tracking-wide text-slate-500">
                按站点累计活跃时长 · 本地保存，刷新不丢失
              </p>
            </div>
            <button id="siteStatsReset" type="button" class="ghost-btn" title="清空本地累计的站点时长与流量统计">重置统计</button>
          </div>
          <div id="appDurationWrap" class="app-chart-wrap">
            <canvas id="appDurationChart" aria-label="站点活跃时长统计"></canvas>
            <div id="appDurationEmpty" class="chart-empty">暂无累计数据，开启审计后自动统计</div>
          </div>
          <div id="appDurationMeta" class="mt-2 text-[10px] font-mono text-slate-600">累计 0 分钟 · 0 个站点</div>
        </section>

        <!-- 站点流量 Top：按站点累计字节数排序 -->
        <section id="siteTopCard" class="card fade-in">
          <div class="mb-2 flex flex-wrap items-start justify-between gap-2">
            <div>
              <div class="card-title"><span class="accent"></span>站点流量 Top 8</div>
              <p class="mt-1 text-[10px] tracking-wide text-slate-500">
                按站点累计上下行字节数排序 · 本地保存
              </p>
            </div>
            <span id="siteTopMeta" class="text-[10px] font-mono text-slate-500">累计 0 B</span>
          </div>
          <div id="siteTopList" class="site-top-list">
            <div class="audit-empty">暂无累计流量，开启审计后自动统计</div>
          </div>
        </section>
      </div>
    </div>

    <!-- 流量审计（五元组，不解密内容） -->
    <section id="auditCard" class="card fade-in xl:col-span-12">
      <!-- 固定高度头部：空数据 / 加载中 / 有数据时高度一致，避免首屏跳动 -->
      <div class="audit-header">
        <div class="min-w-0">
          <div class="card-title"><span class="accent"></span>流量审计 · 五元组</div>
          <p class="audit-subtitle">仅记录五元组与字节数 · 不解析、不解密内容</p>
        </div>
        <div class="audit-header-actions">
          <label for="auditIface" class="sr-only">抓包网卡</label>
          <select id="auditIface" class="select-field" title="选择抓包网卡">
            <option value="__all__">全部网卡</option>
          </select>
          <label class="switch" title="开启 / 关闭抓包审计">
            <input id="auditToggle" type="checkbox">
            <span class="switch-slider"></span>
          </label>
          <span id="auditState" class="state-badge idle">关闭</span>
        </div>
      </div>

      <div id="auditMessage" class="audit-message"></div>

      <div class="audit-stats mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        <div class="net-stat">
          <div class="soft-label">Flow 总数</div>
          <div id="auditFlowCount" class="num">0</div>
        </div>
        <div class="net-stat">
          <div class="soft-label">代理转发</div>
          <div id="auditProxyCount" class="num tone-violet">0</div>
        </div>
        <div class="net-stat">
          <div class="soft-label">抓包量</div>
          <div id="auditPacketCount" class="num">0</div>
        </div>
        <div class="net-stat">
          <div class="soft-label">累计字节</div>
          <div id="auditByteCount" class="num">0 B</div>
        </div>
      </div>

      <!-- 检索 / 筛选工具条：桌面端强制单行，只过滤前端展示，不影响后端抓包 -->
      <div class="audit-commandbar">
        <div class="audit-cmd-left">
          <span class="audit-inline-label">筛选</span>
          <select id="auditTypeFilter" class="select-field audit-type-select" title="按流量类型筛选">
            <option value="all">全部类型</option>
            <option value="local">本机进程流量</option>
            <option value="proxy">代理转发流量</option>
          </select>
          <select id="auditSiteFilter" class="select-field audit-site-select" title="按站点筛选">
            <option value="">全部站点</option>
          </select>
          <button id="auditFilterReset" type="button" class="ghost-btn" title="清空搜索并重置所有筛选">重置筛选</button>
        </div>
        <div class="audit-cmd-right">
          <div class="audit-search">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
              <circle cx="11" cy="11" r="7"></circle>
              <path d="m20 20-3.2-3.2"></path>
            </svg>
            <input id="auditSearch" type="search" autocomplete="off" spellcheck="false"
                   placeholder="搜索 IP / 端口 / 站点 / 进程 / PID / 协议…" />
            <button id="auditSearchClear" type="button" class="audit-search-clear" title="清空搜索">×</button>
          </div>
          <span id="auditFilterHint" class="audit-filter-hint">0 / 0</span>
          <button id="auditPause" type="button" class="chip" title="暂停 / 继续表格实时刷新">
            暂停刷新
          </button>
          <span id="auditPauseHint" class="audit-filter-hint audit-pause-hint"></span>
          <label for="auditMaxLogs" class="audit-inline-label">最大条数</label>
          <select id="auditMaxLogs" class="select-field audit-max-select">
            <option value="100">100</option>
            <option value="300">300</option>
            <option value="500" selected>500</option>
            <option value="1000">1000</option>
            <option value="2000">2000</option>
          </select>
          <button id="auditScrollLatest" type="button" class="ghost-btn" title="滚动到最新一行">最新</button>
          <button id="auditClear" type="button" class="ghost-btn">清空</button>
        </div>
      </div>

      <div class="audit-scroll">
        <div class="audit-head">
          <span>首次出现</span>
          <span>类型</span>
          <span>进程</span>
          <span>协议</span>
          <span>源地址</span>
          <span>目的地址</span>
          <span>访问站点</span>
          <span>流量</span>
          <span>说明</span>
        </div>
        <div id="auditList" class="audit-list scroll-area">
          <div class="audit-empty">抓包审计默认关闭，开启后实时展示五元组流量</div>
        </div>
      </div>

      <p class="mt-2 text-[10px] leading-relaxed text-slate-600">
        仅审计五元组，不读取内容，不做 HTTPS 解密。捕获需 root / CAP_NET_RAW；Windows 需安装 Npcap 并以管理员运行。
        代理识别基于监听端口、进程特征与出站连接，无法关联时会标记为“本机进程流量”。
      </p>
    </section>
  </main>

  <footer class="mt-4 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-600">
    <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span class="inline-flex items-center gap-1.5"><span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>WebSocket 实时推送</span>
      <span>采样间隔 <span id="sampleIntervalText">1s</span></span>
      <span>最后更新：<span id="lastUpdate" class="font-mono text-slate-500">等待数据</span></span>
    </div>
    <div class="flex items-center gap-3">
      <span>采集耗时：<span id="sampleMs" class="font-mono text-slate-500">--</span></span>
      <span class="hidden sm:inline">FastAPI · psutil · scapy · Chart.js</span>
    </div>
  </footer>
</div>

<script>
  (() => {
    "use strict";

    // ---------------------------------------------------------------------
    // 常量与状态
    // ---------------------------------------------------------------------
    const MAX_POINTS = 120;
    const DEFAULT_THRESHOLDS = { cpu: 85, mem: 90, netSpeed: 12.5 };
    const $ = (id) => document.getElementById(id);

    const charts = { cpu: null, mem: null, net: null, app: null };
    const state = {
      labels: [],
      cpuHistory: [],
      memHistory: { mem: [], swap: [] },
      netHistory: new Map(),
      netSelectSignature: "",
      selectedNet: "__all__",
      coreCount: 0,
      lastData: null,
      thresholds: loadThresholds(),
      ifaceSignature: "",
      audit: {
        // 前端保留的审计历史；WebSocket 只发最近更新的增量
        flows: new Map(),
        nodes: new Map(),
        pending: new Map(),  // 暂停期间的新数据，继续刷新时合并，避免出现数据断层
        filter: "all",       // 兼容旧字段：all / local / proxy
        search: "",          // 实时搜索关键词
        siteFilter: "",      // 站点快速筛选（站点显示名）
        paused: false,       // 暂停表格实时刷新
        sitesSignature: "",  // 站点下拉框选项签名，避免重复重建
        maxLogs: 500,
        initialized: false,
        generation: null,
        toggling: false,
        ifaceSignature: ""
      },
      // 站点累计统计（本地持久化，刷新不丢失）
      siteStats: {
        sites: {},       // 站点名 -> {seconds, bytes, firstSeen, lastSeen}
        flowBytes: {},   // flow id -> 已统计的字节数，避免重复累加
        lastTick: 0,
        lastSaved: 0,
        loaded: false
      },
      socket: null,
      reconnectTimer: null,
      reconnectAttempt: 0,
      connected: false
    };

    // ---------------------------------------------------------------------
    // 通用格式化
    // ---------------------------------------------------------------------
    function num(value, fallback = 0) {
      const parsed = Number(value);
      return Number.isFinite(parsed) ? parsed : fallback;
    }

    function clamp(value, min, max) {
      return Math.min(max, Math.max(min, value));
    }

    function formatBytes(bytes, decimals = 1) {
      const value = num(bytes, 0);
      if (value <= 0) return "0 B";
      const units = ["B", "KB", "MB", "GB", "TB", "PB"];
      const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)));
      const scaled = value / Math.pow(1024, index);
      const digits = index === 0 ? 0 : decimals;
      return `${scaled.toFixed(digits)} ${units[index]}`;
    }

    function formatRate(bytesPerSecond) {
      return `${formatBytes(bytesPerSecond, 1)}/s`;
    }

    function formatRateShort(value) {
      const rate = num(value, 0);
      if (rate >= 1024 ** 3) return `${(rate / 1024 ** 3).toFixed(1)}G/s`;
      if (rate >= 1024 ** 2) return `${(rate / 1024 ** 2).toFixed(1)}M/s`;
      if (rate >= 1024) return `${(rate / 1024).toFixed(1)}K/s`;
      return `${rate.toFixed(0)}B/s`;
    }

    function formatEndpoint(ip, port) {
      const address = String(ip || "").trim();
      if (!address) return "--";
      const suffix = num(port, 0) > 0 ? `:${num(port, 0)}` : "";
      if (address.includes(":")) return `[${address}]${suffix}`;
      return `${address}${suffix}`;
    }

    function formatLinkSpeed(mbps) {
      const value = num(mbps, 0);
      if (value <= 0) return "速率未知";
      if (value >= 1000) return `${(value / 1000).toFixed(value % 1000 === 0 ? 0 : 1)} Gbps`;
      return `${Math.round(value)} Mbps`;
    }

    function formatUptime(seconds) {
      let total = Math.max(0, Math.floor(num(seconds, 0)));
      const days = Math.floor(total / 86400);
      total %= 86400;
      const hours = Math.floor(total / 3600);
      total %= 3600;
      const minutes = Math.floor(total / 60);
      if (days > 0) return `${days} 天 ${hours} 小时 ${minutes} 分`;
      if (hours > 0) return `${hours} 小时 ${minutes} 分`;
      return `${minutes} 分 ${total % 60} 秒`;
    }

    function formatDateTime(epochSeconds) {
      const value = num(epochSeconds, 0);
      if (value <= 0) return "--";
      return new Date(value * 1000).toLocaleString("zh-CN", {
        hour12: false,
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
      });
    }

    function escapeHtml(value) {
      return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function levelFor(value, redThreshold) {
      const red = clamp(num(redThreshold, 85), 50, 100);
      const warn = Math.max(1, red - 15);
      if (value >= red) return "danger";
      if (value >= warn) return "warn";
      return "ok";
    }

    function levelLabel(level) {
      if (level === "danger") return "过载";
      if (level === "warn") return "预警";
      if (level === "ok") return "正常";
      return "等待";
    }

    function setStateBadge(element, level, label) {
      if (!element) return;
      const safeLevel = ["ok", "warn", "danger", "idle"].includes(level) ? level : "idle";
      element.className = `state-badge ${safeLevel}`;
      element.textContent = label || levelLabel(safeLevel);
    }

    function setMeter(element, percent, level) {
      if (!element) return;
      const safePercent = clamp(num(percent, 0), 0, 100);
      element.style.width = `${safePercent}%`;
      element.className = ["warn", "danger"].includes(level) ? level : "";
    }

    function sampleLabel(isoTimestamp) {
      let date = new Date(isoTimestamp);
      if (Number.isNaN(date.getTime())) date = new Date();
      return date.toLocaleTimeString("zh-CN", { hour12: false });
    }

    function trimHistory(array) {
      if (array.length > MAX_POINTS) array.splice(0, array.length - MAX_POINTS);
    }

    function formatSeconds(value) {
      const seconds = Math.max(0, num(value, 0));
      if (seconds < 60) return `${Number.isInteger(seconds) ? seconds : seconds.toFixed(1)} 秒`;
      const minutes = seconds / 60;
      return `${Number.isInteger(minutes) ? minutes : minutes.toFixed(1)} 分钟`;
    }

    function updateSamplingInfo(data) {
      const interval = num(data?.meta?.sample_interval, 2);
      const processInterval = num(data?.meta?.process_interval, 5);
      const span = interval * MAX_POINTS;

      const cpuMeta = $("cpuChartMeta");
      if (cpuMeta) cpuMeta.textContent = `每核心使用率 · 最近 ${formatSeconds(span)} · ${formatSeconds(interval)}采样`;
      const netMeta = $("netChartMeta");
      if (netMeta) netMeta.textContent = `WebSocket 推送 · 最近 ${formatSeconds(span)} · ${formatSeconds(interval)}采样`;
      const sampleText = $("sampleIntervalText");
      if (sampleText) sampleText.textContent = formatSeconds(interval);

      return processInterval;
    }

    function loadThresholds() {
      try {
        const stored = JSON.parse(localStorage.getItem("system-monitor-thresholds") || "null");
        return {
          cpu: clamp(num(stored?.cpu, DEFAULT_THRESHOLDS.cpu), 50, 100),
          mem: clamp(num(stored?.mem, DEFAULT_THRESHOLDS.mem), 50, 100),
          netSpeed: clamp(num(stored?.netSpeed, DEFAULT_THRESHOLDS.netSpeed), 0.1, 10000)
        };
      } catch (_error) {
        return { ...DEFAULT_THRESHOLDS };
      }
    }

    function saveThresholds() {
      try {
        localStorage.setItem("system-monitor-thresholds", JSON.stringify(state.thresholds));
      } catch (_error) {
        // 隐私模式或存储空间不足时忽略即可。
      }
    }

    // ---------------------------------------------------------------------
    // 昼夜主题
    // ---------------------------------------------------------------------
    function currentTheme() {
      return document.documentElement.dataset.theme === "light" ? "light" : "dark";
    }

    function chartPalette() {
      const light = currentTheme() === "light";
      return {
        tick: light ? "#5b6b7f" : "#50647a",
        legend: light ? "#475569" : "#7d93aa",
        grid: light ? "rgba(15, 23, 42, .09)" : "rgba(148, 163, 184, .065)",
        tooltipBg: light ? "rgba(255, 255, 255, .97)" : "rgba(5, 10, 18, .96)",
        tooltipBorder: light ? "rgba(15, 23, 42, .16)" : "rgba(148, 163, 184, .22)",
        tooltipTitle: light ? "#0f1c2e" : "#e2e8f0",
        tooltipBody: light ? "#475569" : "#9fb3c8",
        mem: light ? "#0891b2" : "#22d3ee",
        memFill: light ? "rgba(8, 145, 178, .1)" : "rgba(34, 211, 238, .09)",
        swap: light ? "#7c3aed" : "#a78bfa",
        swapFill: light ? "rgba(124, 58, 237, .06)" : "rgba(167, 139, 250, .05)",
        down: light ? "#0891b2" : "#22d3ee",
        downFill: light ? "rgba(8, 145, 178, .09)" : "rgba(34, 211, 238, .08)",
        up: light ? "#b45309" : "#fbbf24",
        upFill: light ? "rgba(180, 83, 9, .07)" : "rgba(251, 191, 36, .055)"
      };
    }

    function applyChartTheme() {
      if (typeof Chart === "undefined") return;
      const palette = chartPalette();
      Chart.defaults.color = palette.legend;

      if (charts.cpu) {
        charts.cpu.data.datasets.forEach((dataset, index) => {
          dataset.borderColor = coreColor(index);
          dataset.backgroundColor = coreColor(index);
        });
      }
      if (charts.mem) {
        charts.mem.data.datasets[0].borderColor = palette.mem;
        charts.mem.data.datasets[0].backgroundColor = palette.memFill;
        charts.mem.data.datasets[1].borderColor = palette.swap;
        charts.mem.data.datasets[1].backgroundColor = palette.swapFill;
      }
      if (charts.net) {
        charts.net.data.datasets[0].borderColor = palette.down;
        charts.net.data.datasets[0].backgroundColor = palette.downFill;
        charts.net.data.datasets[1].borderColor = palette.up;
        charts.net.data.datasets[1].backgroundColor = palette.upFill;
      }

      [charts.cpu, charts.mem, charts.net, charts.app].filter(Boolean).forEach((chart) => {
        const options = chart.options;
        if (options?.plugins?.legend?.labels) options.plugins.legend.labels.color = palette.legend;
        if (options?.plugins?.tooltip) {
          Object.assign(options.plugins.tooltip, {
            backgroundColor: palette.tooltipBg,
            borderColor: palette.tooltipBorder,
            titleColor: palette.tooltipTitle,
            bodyColor: palette.tooltipBody
          });
        }
        if (options?.scales?.x?.ticks) options.scales.x.ticks.color = palette.tick;
        if (options?.scales?.y?.ticks) options.scales.y.ticks.color = palette.tick;
        if (options?.scales?.y?.grid) options.scales.y.grid.color = palette.grid;
        chart.update("none");
      });
    }

    function setTheme(theme, persist = true) {
      const next = theme === "light" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      document.documentElement.style.colorScheme = next;

      const colorSchemeMeta = $("colorSchemeMeta");
      if (colorSchemeMeta) colorSchemeMeta.setAttribute("content", next);
      const themeColorMeta = $("themeColorMeta");
      if (themeColorMeta) themeColorMeta.setAttribute("content", next === "light" ? "#eef3fa" : "#050910");

      const isLight = next === "light";
      const button = $("themeBtn");
      if (button) {
        button.setAttribute("aria-label", isLight ? "切换到夜间模式" : "切换到日间模式");
        button.title = isLight ? "当前为日间模式，点击切换到夜间" : "当前为夜间模式，点击切换到日间";
        $("themeIconSun")?.classList.toggle("hidden", !isLight);
        $("themeIconMoon")?.classList.toggle("hidden", isLight);
        const label = $("themeLabel");
        if (label) label.textContent = isLight ? "日间" : "夜间";
      }

      if (persist) {
        try {
          localStorage.setItem("system-monitor-theme", next);
        } catch (_error) {
          // 隐私模式下无法持久化，本次切换仍然生效。
        }
      }

      applyChartTheme();
    }

    function setupTheme() {
      // 首屏脚本已先行设置 data-theme，这里只同步按钮、meta 与图表配色。
      setTheme(currentTheme(), false);

      $("themeBtn")?.addEventListener("click", () => {
        setTheme(currentTheme() === "light" ? "dark" : "light");
      });

      // 用户尚未手动选择时，跟随系统主题变化。
      if (window.matchMedia) {
        const media = window.matchMedia("(prefers-color-scheme: light)");
        const onChange = (event) => {
          try {
            if (localStorage.getItem("system-monitor-theme")) return;
          } catch (_error) {
            // 忽略，继续跟随系统。
          }
          setTheme(event.matches ? "light" : "dark", false);
        };
        if (media.addEventListener) media.addEventListener("change", onChange);
        else if (media.addListener) media.addListener(onChange);
      }
    }


    // ---------------------------------------------------------------------
    // Chart.js 图表
    // ---------------------------------------------------------------------
    function coreColor(index) {
      const hue = (190 + index * 47) % 360;
      const light = currentTheme() === "light";
      const lightness = light ? 42 : 66;
      const saturation = light ? 70 : 82;
      return `hsla(${hue}, ${saturation}%, ${lightness}%, ${index < 8 ? 0.95 : 0.7})`;
    }

    function lineTooltip() {
      const palette = chartPalette();
      return {
        backgroundColor: palette.tooltipBg,
        borderColor: palette.tooltipBorder,
        borderWidth: 1,
        titleColor: palette.tooltipTitle,
        bodyColor: palette.tooltipBody,
        padding: 10,
        cornerRadius: 9,
        displayColors: true
      };
    }

    function baseLineOptions(options = {}) {
      const palette = chartPalette();
      return {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        normalized: true,
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: {
            display: Boolean(options.legend),
            position: "bottom",
            labels: {
              color: palette.legend,
              usePointStyle: true,
              pointStyle: "line",
              boxWidth: 18,
              boxHeight: 2,
              padding: 12,
              font: { size: 9 }
            }
          },
          tooltip: {
            ...lineTooltip(),
            callbacks: options.tooltipLabel ? { label: options.tooltipLabel } : {}
          }
        },
        scales: {
          x: {
            grid: { display: false },
            border: { display: false },
            ticks: {
              color: palette.tick,
              maxTicksLimit: 6,
              maxRotation: 0,
              autoSkip: true,
              font: { size: 9 }
            }
          },
          y: {
            beginAtZero: true,
            suggestedMax: options.yMax ?? 100,
            grid: { color: palette.grid },
            border: { display: false },
            ticks: {
              color: palette.tick,
              padding: 6,
              font: { size: 9 },
              callback: options.yTick || ((value) => `${value}%`)
            }
          }
        },
        elements: {
          line: { borderWidth: 1.6, tension: 0.35 },
          point: { radius: 0, hitRadius: 8, hoverRadius: 2 }
        }
      };
    }

    function createCpuDatasets(count) {
      return Array.from({ length: count }, (_, index) => ({
        label: `核心 ${index}`,
        data: state.cpuHistory[index] || [],
        borderColor: coreColor(index),
        backgroundColor: coreColor(index),
        borderWidth: count > 12 ? 1 : 1.6,
        pointRadius: 0,
        tension: 0.32,
        fill: false,
        spanGaps: true
      }));
    }

    function syncCpuDatasets(count) {
      if (!charts.cpu) return;
      const safeCount = Math.max(1, num(count, 1));
      if (safeCount === state.coreCount && charts.cpu.data.datasets.length === safeCount) {
        return;
      }

      // CPU 核心数在运行中基本不会变化，这里只处理首次初始化和极端热插拔情况。
      state.coreCount = safeCount;
      state.cpuHistory = Array.from({ length: safeCount }, () => []);
      charts.cpu.data.datasets = createCpuDatasets(safeCount);
      charts.cpu.options.plugins.legend.display = safeCount <= 8;
      charts.cpu.update("none");
    }

    function ensureCharts(data) {
      if (charts.cpu) return;
      if (typeof Chart === "undefined") {
        $("chartWarning")?.classList.add("show");
        return;
      }

      Chart.defaults.font.family = '"Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif';
      Chart.defaults.font.size = 10;
      const palette = chartPalette();
      Chart.defaults.color = palette.legend;

      const coreCount = Math.max(
        1,
        Array.isArray(data?.cpu?.per_core) ? data.cpu.per_core.length : 0,
        num(data?.cpu?.logical_cores, 1)
      );
      state.coreCount = coreCount;
      state.cpuHistory = Array.from({ length: coreCount }, () => []);

      charts.cpu = new Chart($("cpuChart"), {
        type: "line",
        data: { labels: [], datasets: createCpuDatasets(coreCount) },
        options: baseLineOptions({
          legend: coreCount <= 8,
          yMax: 100,
          tooltipLabel: (context) => `${context.dataset.label}: ${num(context.parsed.y).toFixed(1)}%`
        })
      });

      charts.mem = new Chart($("memChart"), {
        type: "line",
        data: {
          labels: [],
          datasets: [
            {
              label: "内存",
              data: [],
              borderColor: palette.mem,
              backgroundColor: palette.memFill,
              fill: true,
              borderWidth: 1.8,
              pointRadius: 0,
              tension: 0.35
            },
            {
              label: "Swap",
              data: [],
              borderColor: palette.swap,
              backgroundColor: palette.swapFill,
              borderWidth: 1.3,
              borderDash: [4, 3],
              fill: false,
              pointRadius: 0,
              tension: 0.35
            }
          ]
        },
        options: baseLineOptions({
          legend: true,
          yMax: 100,
          tooltipLabel: (context) => `${context.dataset.label}: ${num(context.parsed.y).toFixed(1)}%`
        })
      });

      charts.net = new Chart($("netChart"), {
        type: "line",
        data: {
          labels: [],
          datasets: [
            {
              label: "下载",
              data: [],
              borderColor: palette.down,
              backgroundColor: palette.downFill,
              fill: true,
              borderWidth: 1.8,
              pointRadius: 0,
              tension: 0.3
            },
            {
              label: "上传",
              data: [],
              borderColor: palette.up,
              backgroundColor: palette.upFill,
              fill: true,
              borderWidth: 1.5,
              pointRadius: 0,
              tension: 0.3
            }
          ]
        },
        options: baseLineOptions({
          legend: true,
          yMax: undefined,
          yTick: (value) => formatRateShort(value),
          tooltipLabel: (context) => `${context.dataset.label}: ${formatRate(context.parsed.y)}`
        })
      });
    }

    function recordNetworkSeries(key, upload, download, label) {
      if (!state.netHistory.has(key)) {
        state.netHistory.set(key, { labels: [], up: [], down: [] });
      }
      const series = state.netHistory.get(key);
      series.labels.push(label);
      series.up.push(Math.max(0, num(upload)));
      series.down.push(Math.max(0, num(download)));
      trimHistory(series.labels);
      trimHistory(series.up);
      trimHistory(series.down);
    }

    function renderNetworkChart() {
      if (!charts.net) return;
      const series = state.netHistory.get(state.selectedNet) || state.netHistory.get("__all__");
      if (!series) return;
      charts.net.data.labels = series.labels;
      charts.net.data.datasets[0].data = series.down;
      charts.net.data.datasets[1].data = series.up;
      charts.net.update("none");
    }

    function renderCharts(data, label) {
      if (!charts.cpu) ensureCharts(data);
      if (!charts.cpu) return;

      const cores = Array.isArray(data?.cpu?.per_core) ? data.cpu.per_core : [];
      syncCpuDatasets(cores.length || state.coreCount || 1);

      state.labels.push(label);
      trimHistory(state.labels);

      state.cpuHistory.forEach((history, index) => {
        history.push(clamp(num(cores[index], 0), 0, 100));
        trimHistory(history);
      });

      charts.cpu.data.labels = state.labels;
      charts.cpu.data.datasets.forEach((dataset, index) => {
        dataset.data = state.cpuHistory[index] || [];
      });
      charts.cpu.update("none");

      const memory = data?.memory || {};
      state.memHistory.mem.push(clamp(num(memory.percent), 0, 100));
      state.memHistory.swap.push(clamp(num(memory?.swap?.percent), 0, 100));
      trimHistory(state.memHistory.mem);
      trimHistory(state.memHistory.swap);
      charts.mem.data.labels = state.labels;
      charts.mem.data.datasets[0].data = state.memHistory.mem;
      charts.mem.data.datasets[1].data = state.memHistory.swap;
      charts.mem.update("none");

      const network = data?.network || {};
      recordNetworkSeries(
        "__all__",
        network.total_upload_speed,
        network.total_download_speed,
        label
      );
      (network.interfaces || []).forEach((iface) => {
        // 回环网卡不进入下拉框，也无需保存曲线，节省内存。
        if (iface.is_loopback) return;
        recordNetworkSeries(
          String(iface.name),
          iface.upload_speed,
          iface.download_speed,
          label
        );
      });
      renderNetworkChart();
    }

    // ---------------------------------------------------------------------
    // 页面数据渲染
    // ---------------------------------------------------------------------
    function updateNetworkCurrentStats(data) {
      const network = data?.network || {};
      const interfaces = Array.isArray(network.interfaces) ? network.interfaces : [];
      let down = num(network.total_download_speed);
      let up = num(network.total_upload_speed);

      if (state.selectedNet !== "__all__") {
        const selected = interfaces.find((iface) => String(iface.name) === state.selectedNet);
        down = selected ? num(selected.download_speed) : 0;
        up = selected ? num(selected.upload_speed) : 0;
      }

      $("netDownNow").textContent = formatRate(down);
      $("netUpNow").textContent = formatRate(up);
    }

    function renderSummary(data) {
      const cpu = data?.cpu || {};
      const memory = data?.memory || {};
      const network = data?.network || {};
      const machine = data?.machine || {};

      // CPU
      const cpuPercent = clamp(num(cpu.percent), 0, 100);
      const cpuLevel = levelFor(cpuPercent, state.thresholds.cpu);
      const cpuValue = $("cpuValue");
      if (cpuValue) cpuValue.innerHTML = `${cpuPercent.toFixed(1)}<span class="unit">%</span>`;
      if (cpuValue) cpuValue.className = `kpi-value tone-${cpuLevel}`;
      setMeter($("cpuBar"), cpuPercent, cpuLevel);
      setStateBadge($("cpuState"), cpuLevel, levelLabel(cpuLevel));
      $("kpiCpu").dataset.state = cpuLevel;
      const physical = num(cpu.physical_cores, machine.cpu_cores_physical);
      const logical = num(cpu.logical_cores, machine.cpu_cores_logical);
      $("cpuSub").textContent = `${physical || "--"} 物理 / ${logical || "--"} 逻辑核心`;

      // 内存
      const memPercent = clamp(num(memory.percent), 0, 100);
      const memLevel = levelFor(memPercent, state.thresholds.mem);
      const memValue = $("memValue");
      if (memValue) memValue.innerHTML = `${memPercent.toFixed(1)}<span class="unit">%</span>`;
      if (memValue) memValue.className = `kpi-value tone-${memLevel}`;
      setMeter($("memBar"), memPercent, memLevel);
      setStateBadge($("memState"), memLevel, levelLabel(memLevel));
      $("kpiMem").dataset.state = memLevel;
      $("memSub").textContent = `${formatBytes(memory.used)} / ${formatBytes(memory.total)}`;
      setMeter($("memBigBar"), memPercent, memLevel);
      $("memPercent").textContent = `${memPercent.toFixed(1)}%`;
      $("memUsed").textContent = formatBytes(memory.used);
      $("memTotal").textContent = formatBytes(memory.total);
      $("memAvail").textContent = formatBytes(memory.available);
      setStateBadge($("memBadge"), memLevel, levelLabel(memLevel));

      const swap = memory.swap || {};
      const swapPercent = clamp(num(swap.percent), 0, 100);
      const swapLevel = levelFor(swapPercent, state.thresholds.mem);
      setMeter($("swapBar"), swapPercent, swapLevel);
      $("swapText").textContent = swap.total > 0
        ? `${formatBytes(swap.used)} / ${formatBytes(swap.total)} · ${swapPercent.toFixed(1)}%`
        : "未启用 / 无 Swap";

      // 网络
      const down = num(network.total_download_speed);
      const up = num(network.total_upload_speed);
      $("netDown").textContent = formatRate(down);
      $("netUp").textContent = formatRate(up);
      updateNetworkCurrentStats(data);
      const physicalInterfaces = (network.interfaces || []).filter((item) => !item.is_loopback);
      // 只把“曾经有流量”的网卡纳入断连告警，避免 Windows 上大量
      // 未使用的虚拟适配器（0 B、永远断开）让总吞吐卡片一直变红。
      const downInterfaces = physicalInterfaces.filter(
        (item) => !item.is_up && (num(item.bytes_sent) + num(item.bytes_recv)) > 0
      );
      const maxSpeed = physicalInterfaces.reduce(
        (max, item) => Math.max(max, num(item.upload_speed), num(item.download_speed)),
        0
      );
      const speedLimit = Math.max(0.1, num(state.thresholds.netSpeed, 12.5)) * 1024 * 1024;
      let netLevel = "ok";
      if (physicalInterfaces.length === 0) netLevel = "idle";
      else if (downInterfaces.length > 0) netLevel = "danger";
      else if (maxSpeed >= speedLimit) netLevel = "danger";
      else if (maxSpeed >= speedLimit * 0.8) netLevel = "warn";
      $("kpiNet").dataset.state = netLevel;
      $("netSub").textContent = physicalInterfaces.length
        ? `${physicalInterfaces.length} 张非回环 · ${downInterfaces.length} 张断开`
        : "未发现非回环网卡";
      $("netCardTotalDown").textContent = formatBytes(network.total_bytes_recv);
      $("netCardTotalUp").textContent = formatBytes(network.total_bytes_sent);
      setStateBadge(
        $("netState"),
        netLevel,
        netLevel === "ok" ? "实时" : netLevel === "warn" ? "接近阈值" : netLevel === "danger" ? "告警" : "等待"
      );
      $("netTotalDown").textContent = formatBytes(network.total_bytes_recv);
      $("netTotalUp").textContent = formatBytes(network.total_bytes_sent);

      // 温度
      const temperature = cpu.temperature || {};
      const tempAvailable = Boolean(temperature.available) && temperature.current !== null;
      if (tempAvailable) {
        const temp = num(temperature.current);
        const tempLevel = temp >= 85 ? "danger" : temp >= 70 ? "warn" : "ok";
        const tempValue = $("tempValue");
        if (tempValue) tempValue.innerHTML = `${temp.toFixed(0)}<span class="unit">°C</span>`;
        if (tempValue) tempValue.className = `kpi-value tone-${tempLevel}`;
        setStateBadge($("tempState"), tempLevel, tempLevel === "ok" ? "正常" : levelLabel(tempLevel));
        $("kpiTemp").dataset.state = tempLevel;
        $("tempSub").textContent = `当前最高温度 · ${temperature.sensors?.length || 0} 个读数`;
        $("tempSensorCount").textContent = `${temperature.sensors?.length || 0} 个`;
      } else {
        const tempValue = $("tempValue");
        if (tempValue) tempValue.innerHTML = `--<span class="unit">°C</span>`;
        if (tempValue) tempValue.className = "kpi-value tone-idle";
        setStateBadge($("tempState"), "idle", "不可用");
        $("kpiTemp").dataset.state = "idle";
        $("tempSub").textContent = temperature.reason || "传感器不可用";
        $("tempSensorCount").textContent = "0 个";
      }

      // CPU 详情
      $("cpuPct").textContent = `${cpuPercent.toFixed(1)}%`;
      $("cpuFreq").textContent = cpu.frequency_mhz
        ? `${Math.round(num(cpu.frequency_mhz))} MHz`
        : "频率未知";
      setStateBadge($("cpuBadge"), cpuLevel, levelLabel(cpuLevel));
      $("cpuCard").dataset.state = cpuLevel;
      $("memCard").dataset.state = memLevel;
    }

    function renderCpuCores(data) {
      const cores = Array.isArray(data?.cpu?.per_core) ? data.cpu.per_core : [];
      const grid = $("coreGrid");
      $("coreCountLabel").textContent = `${cores.length} 核心`;

      if (cores.length === 0) {
        grid.innerHTML = '<div class="text-[11px] text-slate-600">暂无可用的每核心数据</div>';
        grid.dataset.count = "0";
        return;
      }

      if (grid.dataset.count !== String(cores.length)) {
        grid.innerHTML = cores.map((_, index) => `
          <div class="core-chip">
            <div class="core-top">
              <span>CPU ${index}</span>
              <span id="coreVal${index}" class="core-val">--</span>
            </div>
            <div class="meter"><i id="coreBar${index}"></i></div>
          </div>
        `).join("");
        grid.dataset.count = String(cores.length);
      }

      cores.forEach((value, index) => {
        const percent = clamp(num(value), 0, 100);
        const level = levelFor(percent, state.thresholds.cpu);
        const valueElement = $(`coreVal${index}`);
        if (valueElement) {
          valueElement.textContent = `${percent.toFixed(0)}%`;
          valueElement.className = `core-val tone-${level}`;
        }
        setMeter($(`coreBar${index}`), percent, level);
      });

      const temperature = data?.cpu?.temperature || {};
      if (temperature.available && Array.isArray(temperature.sensors) && temperature.sensors.length > 0) {
        const readable = temperature.sensors.slice(0, 3).map((sensor) => {
          const label = sensor.label && sensor.label !== sensor.chip ? sensor.label : sensor.chip;
          return `${label} ${num(sensor.current).toFixed(0)}°C`;
        });
        $("tempDetail").textContent = `峰值 ${num(temperature.current).toFixed(1)}°C · ${readable.join(" · ")}`;
        const tempLevel = num(temperature.current) >= 85 ? "danger" : num(temperature.current) >= 70 ? "warn" : "ok";
        $("tempDetailState").textContent = levelLabel(tempLevel);
        $("tempDetailState").className = `text-[10px] tone-${tempLevel}`;
      } else {
        $("tempDetail").textContent = temperature.reason || "系统未提供可读的 CPU 温度传感器";
        $("tempDetailState").textContent = "不可用";
        $("tempDetailState").className = "text-[10px] text-slate-500";
      }
    }

    function renderMachine(data) {
      const machine = data?.machine || {};
      // 配置卡里的网卡列表也过滤回环，避免把 lo 当成物理网卡。
      const interfaces = (data?.network?.interfaces || machine.interfaces || [])
        .filter((iface) => !iface.is_loopback);

      $("sysHost").textContent = machine.hostname || "--";
      $("sysOs").textContent = machine.os || "--";
      $("sysCpu").textContent = machine.cpu_model || "--";
      $("sysCores").textContent = `${machine.cpu_cores_physical || "--"} 物理 / ${machine.cpu_cores_logical || "--"} 逻辑`;
      $("sysMemory").textContent = formatBytes(machine.total_memory);
      $("sysDisk").textContent = formatBytes(machine.total_disk);
      $("sysUptime").textContent = formatUptime(data?.uptime);
      $("sysArch").textContent = `${machine.architecture || "--"} / Python ${machine.python_version || "--"}`;
      $("ifaceCount").textContent = `${interfaces.length} 张`;

      const list = $("sysIfaceList");
      if (interfaces.length === 0) {
        list.innerHTML = '<div class="py-2 text-[11px] text-slate-600">未发现网卡</div>';
        return;
      }

      list.innerHTML = interfaces.map((iface) => {
        const ip = (iface.ipv4 && iface.ipv4[0]) || (iface.ipv6 && iface.ipv6[0]) || "无 IP";
        const mac = iface.mac || "无 MAC";
        const loopback = iface.is_loopback ? '<span class="ml-1 text-[9px] text-slate-600">回环</span>' : "";
        return `
          <div class="iface-item">
            <div class="min-w-0">
              <div class="flex min-w-0 items-center gap-1.5">
                <span class="iface-dot ${iface.is_up ? "up" : ""}"></span>
                <span class="truncate font-mono text-[11px] text-slate-300" title="${escapeHtml(iface.name)}">${escapeHtml(iface.name)}</span>
                ${loopback}
              </div>
              <div class="mt-0.5 truncate text-[9px] text-slate-600" title="${escapeHtml(mac)}">${escapeHtml(mac)}</div>
            </div>
            <div class="max-w-[42%] truncate text-right font-mono text-[10px] text-slate-500" title="${escapeHtml(ip)}">${escapeHtml(ip)}</div>
          </div>
        `;
      }).join("");
    }

    function renderDisks(data) {
      const disks = Array.isArray(data?.disks) ? data.disks : [];
      const total = disks.reduce((sum, disk) => sum + num(disk.total), 0);
      $("diskTotal").textContent = `总容量 ${formatBytes(total)}`;
      $("diskCount").textContent = `${disks.length} 个分区`;

      const list = $("diskList");
      if (disks.length === 0) {
        list.innerHTML = '<div class="py-4 text-[11px] text-slate-600">未读取到磁盘分区（可能是权限不足或仅有虚拟文件系统）</div>';
        list.dataset.signature = "";
        return;
      }

      const signature = disks.map((disk) => disk.mountpoint).join("|");
      if (list.dataset.signature !== signature) {
        list.innerHTML = disks.map((disk, index) => `
          <div class="disk-item">
            <div class="flex items-center justify-between gap-2">
              <span class="disk-name truncate" title="${escapeHtml(disk.mountpoint)}">${escapeHtml(disk.mountpoint)}</span>
              <span id="diskPct${index}" class="font-mono text-[12px] text-slate-300">--</span>
            </div>
            <div class="mt-1 flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 text-[10px] text-slate-500">
              <span>${escapeHtml(disk.fstype || "本地磁盘")}</span>
              <span id="diskUse${index}" class="font-mono">--</span>
            </div>
            <div class="meter thin mt-2"><i id="diskBar${index}"></i></div>
          </div>
        `).join("");
        list.dataset.signature = signature;
      }

      disks.forEach((disk, index) => {
        const percent = clamp(num(disk.percent), 0, 100);
        const level = percent >= 90 ? "danger" : percent >= 80 ? "warn" : "ok";
        const pctElement = $(`diskPct${index}`);
        if (pctElement) {
          pctElement.textContent = `${percent.toFixed(1)}%`;
          pctElement.className = `font-mono text-[12px] tone-${level}`;
        }
        const useElement = $(`diskUse${index}`);
        if (useElement) {
          useElement.textContent = `已用 ${formatBytes(disk.used)} · 剩余 ${formatBytes(disk.free)}`;
        }
        setMeter($(`diskBar${index}`), percent, level);
      });
    }

    function updateNetSelect(interfaces) {
      const select = $("netSelect");
      // 需求：网卡列表自动过滤 lo 回环网卡，只保留物理 / 虚拟网卡。
      const physical = interfaces.filter((iface) => !iface.is_loopback);
      const options = [{ value: "__all__", label: "全部网卡" }].concat(
        physical.map((iface) => ({
          value: String(iface.name),
          label: String(iface.name)
        }))
      );
      const signature = options.map((option) => option.value).join("\u0000");

      if (signature !== state.netSelectSignature) {
        const previous = state.selectedNet;
        select.innerHTML = "";
        options.forEach((option) => {
          const element = document.createElement("option");
          element.value = option.value;
          element.textContent = option.label;
          select.appendChild(element);
        });
        state.netSelectSignature = signature;
        if (!options.some((option) => option.value === previous)) {
          state.selectedNet = "__all__";
        }
        select.value = state.selectedNet;
      }
    }

    function renderNetworkDetails(data) {
      const network = data?.network || {};
      // 网卡明细同样过滤 lo 回环，保持与下拉框、网卡信息面板一致。
      const interfaces = (Array.isArray(network.interfaces) ? network.interfaces : [])
        .filter((iface) => !iface.is_loopback);
      updateNetSelect(interfaces);

      const list = $("networkList");
      const signature = interfaces.map((iface) => [
        iface.name,
        iface.is_up,
        iface.mac,
        (iface.ipv4 && iface.ipv4[0]) || "",
        (iface.ipv6 && iface.ipv6[0]) || ""
      ].join("|")).join("\u0000");
      if (list.dataset.signature !== signature) {
        list.innerHTML = interfaces.length === 0
          ? '<div class="py-3 text-[11px] text-slate-600">未发现网卡</div>'
          : interfaces.map((iface, index) => {
              const ip = (iface.ipv4 && iface.ipv4[0]) || (iface.ipv6 && iface.ipv6[0]) || "无 IP";
              return `
                <div class="iface-item">
                  <div class="min-w-0">
                    <div class="flex items-center gap-1.5">
                      <span class="iface-dot ${iface.is_up ? "up" : ""}"></span>
                      <span class="truncate font-mono text-[11px] text-slate-300" title="${escapeHtml(iface.name)}">${escapeHtml(iface.name)}</span>
                      ${iface.is_loopback ? '<span class="text-[9px] text-slate-600">回环</span>' : ""}
                    </div>
                    <div class="mt-0.5 truncate font-mono text-[9px] text-slate-600" title="${escapeHtml(ip)}">${escapeHtml(ip)}</div>
                  </div>
                  <div class="ml-3 flex-none text-right font-mono text-[10px] leading-[1.55]">
                    <div class="text-cyan-300">↓ <span id="nicDown${index}">--</span></div>
                    <div class="text-amber-300">↑ <span id="nicUp${index}">--</span></div>
                    <div class="text-[9px] text-slate-600">Σ ↓ <span id="nicTotalDown${index}">--</span> · ↑ <span id="nicTotalUp${index}">--</span></div>
                  </div>
                </div>
              `;
            }).join("");
        list.dataset.signature = signature;
      }

      interfaces.forEach((iface, index) => {
        const down = $(`nicDown${index}`);
        const up = $(`nicUp${index}`);
        const totalDown = $(`nicTotalDown${index}`);
        const totalUp = $(`nicTotalUp${index}`);
        if (down) down.textContent = formatRate(iface.download_speed);
        if (up) up.textContent = formatRate(iface.upload_speed);
        if (totalDown) totalDown.textContent = formatBytes(iface.bytes_recv);
        if (totalUp) totalUp.textContent = formatBytes(iface.bytes_sent);
      });
    }

    function renderInterfacePanel(data) {
      const network = data?.network || {};
      // 需求：自动过滤 lo 回环网卡，只显示物理 / 虚拟网卡。
      const interfaces = (network.interfaces || []).filter((iface) => !iface.is_loopback);
      const panel = $("ifacePanel");
      $("ifacePanelMeta").textContent = `${interfaces.length} 张`;

      if (interfaces.length === 0) {
        panel.innerHTML = '<div class="py-4 text-[11px] text-slate-600">未发现非回环网卡</div>';
        state.ifaceSignature = "";
        return;
      }

      const signature = interfaces.map((iface) => [
        iface.name,
        (iface.ipv4 && iface.ipv4[0]) || "",
        iface.mac || "",
        iface.is_up
      ].join("|")).join("\u0000");

      if (signature !== state.ifaceSignature) {
        panel.innerHTML = interfaces.map((iface, index) => {
          const ip = (iface.ipv4 && iface.ipv4[0]) || (iface.ipv6 && iface.ipv6[0]) || "无 IP";
          const mac = iface.mac || "无 MAC";
          return `
            <div class="iface-card-item">
              <div class="iface-card-head">
                <div class="min-w-0">
                  <div class="flex min-w-0 items-center gap-1.5">
                    <span class="iface-dot ${iface.is_up ? "up" : ""}"></span>
                    <span class="iface-card-name" title="${escapeHtml(iface.name)}">${escapeHtml(iface.name)}</span>
                  </div>
                  <div class="iface-card-sub" title="${escapeHtml(ip)}">${escapeHtml(ip)}</div>
                  <div class="iface-card-sub" title="${escapeHtml(mac)}">${escapeHtml(mac)}</div>
                </div>
                <span id="ifaceState${index}" class="state-badge idle">--</span>
              </div>
              <div class="iface-card-stats">
                <span class="text-slate-500">下载 <span id="ifaceDown${index}" class="font-mono text-cyan-300">--</span></span>
                <span class="text-slate-500">上传 <span id="ifaceUp${index}" class="font-mono text-amber-300">--</span></span>
                <span class="text-slate-600">Σ ↓ <span id="ifaceTotalDown${index}" class="font-mono">--</span></span>
                <span class="text-slate-600">Σ ↑ <span id="ifaceTotalUp${index}" class="font-mono">--</span></span>
              </div>
              <div class="mt-1 flex items-center justify-between gap-2 text-[9px] text-slate-600">
                <span id="ifaceShareText${index}">占比 --</span>
                <span id="ifaceLink${index}">--</span>
              </div>
              <div class="iface-share-track"><i id="ifaceShare${index}"></i></div>
            </div>
          `;
        }).join("");
        state.ifaceSignature = signature;
      }

      const limitBytes = Math.max(0.1, num(state.thresholds.netSpeed, 12.5)) * 1024 * 1024;
      interfaces.forEach((iface, index) => {
        const down = num(iface.download_speed);
        const up = num(iface.upload_speed);
        const maxSpeed = Math.max(down, up);

        let level = "ok";
        let label = "正常";
        const totalTraffic = num(iface.bytes_sent) + num(iface.bytes_recv);
        if (!iface.is_up) {
          // 从未产生过流量的虚拟适配器显示灰色“未连接”，
          // 之前有流量但当前断开的网卡才显示红色“断开”。
          level = totalTraffic > 0 ? "danger" : "idle";
          label = totalTraffic > 0 ? "断开" : "未连接";
        } else if (maxSpeed >= limitBytes) {
          level = "danger";
          label = "超速";
        } else if (maxSpeed >= limitBytes * 0.8) {
          level = "warn";
          label = "偏快";
        }
        setStateBadge($(`ifaceState${index}`), level, label);

        const downElement = $(`ifaceDown${index}`);
        const upElement = $(`ifaceUp${index}`);
        const totalDownElement = $(`ifaceTotalDown${index}`);
        const totalUpElement = $(`ifaceTotalUp${index}`);
        if (downElement) downElement.textContent = formatRate(down);
        if (upElement) upElement.textContent = formatRate(up);
        if (totalDownElement) totalDownElement.textContent = formatBytes(iface.bytes_recv);
        if (totalUpElement) totalUpElement.textContent = formatBytes(iface.bytes_sent);

        const share = clamp(num(iface.download_share), 0, 100);
        const shareElement = $(`ifaceShare${index}`);
        if (shareElement) {
          shareElement.style.width = `${share}%`;
          shareElement.className = "";
        }
        const shareText = $(`ifaceShareText${index}`);
        if (shareText) {
          shareText.textContent = `下行占比 ${share.toFixed(1)}% · 累计 ${num(iface.traffic_share).toFixed(1)}%`;
        }
        const linkElement = $(`ifaceLink${index}`);
        if (linkElement) linkElement.textContent = formatLinkSpeed(iface.speed_mbps);
      });
    }

    // ---------------------------------------------------------------------
    // 流量审计表格
    // ---------------------------------------------------------------------
    function auditCategory(flow) {
      return ["proxy", "local", "other"].includes(flow?.category) ? flow.category : "other";
    }

    function auditFlowSignature(flow) {
      return [
        flow.last_seen,
        flow.bytes,
        flow.packets,
        flow.category,
        flow.direction,
        flow.process,
        flow.pid,
        flow.client_ip,
        flow.client_port,
        flow.client_scope,
        flow.target_ip,
        flow.target_port,
        flow.listen_port,
        flow.domain,
        flow.site,
        flow.site_source
      ].join("|");
    }

    function buildAuditRowInner(flow) {
      const category = auditCategory(flow);
      const tag = category === "proxy" ? "代理转发" : category === "local" ? "本机进程" : "其他";
      const time = (flow.first_seen || flow.last_seen)
        ? new Date(num(flow.first_seen || flow.last_seen) * 1000).toLocaleTimeString("zh-CN", { hour12: false })
        : "--";
      const processName = flow.process || "未知进程";
      const pidText = flow.pid ? `PID ${flow.pid}` : "PID --";
      const direction = flow.direction === "in" ? "入站" : flow.direction === "out" ? "出站" : "转发";
      const src = formatEndpoint(flow.src_ip, flow.src_port);
      const dst = formatEndpoint(flow.dst_ip, flow.dst_port);
      const site = flow.site || "未知站点";
      const domain = flow.domain || "";
      const siteSource = flow.site_source === "sni"
        ? "TLS SNI"
        : flow.site_source === "dns"
          ? "DNS"
          : flow.site_source === "ip"
            ? "IP 反查"
            : "";
      const siteKnown = site !== "未知站点";
      const siteTitle = domain
        ? `${domain}${siteSource ? " · " + siteSource : ""}`
        : "未识别到域名";

      let desc;
      if (category === "proxy") {
        const clientLabel = flow.client_scope === "local" ? "本机客户端" : "外部客户端";
        if (flow.direction === "in") {
          desc = `${clientLabel} ${formatEndpoint(flow.client_ip, flow.client_port)} · 监听 ${flow.listen_port ? ":" + flow.listen_port : "--"} · 目标 ${flow.target_ip ? formatEndpoint(flow.target_ip, flow.target_port) : "待关联"}`;
        } else {
          desc = `转发至 ${formatEndpoint(flow.target_ip, flow.target_port)} · 客户端 ${flow.client_ip ? formatEndpoint(flow.client_ip, flow.client_port) : "待关联"}`;
        }
      } else if (category === "local") {
        desc = `${direction} · ${flow.pid ? "端口已映射到本机进程" : "未匹配到 PID（权限不足或已退出）"}`;
      } else {
        desc = `${direction} · 源和目的都不是本机地址`;
      }

      return `
        <span class="audit-mono">${escapeHtml(time)}</span>
        <span><span class="audit-tag ${category}">${tag}</span></span>
        <span class="min-w-0">
          <span class="audit-process" title="${escapeHtml(processName)}">${escapeHtml(processName)}</span>
          <span class="audit-sub block">${escapeHtml(pidText)}</span>
        </span>
        <span class="audit-sub">${escapeHtml(flow.proto || "--")}</span>
        <span class="audit-mono" title="${escapeHtml(src)}">${escapeHtml(src)}</span>
        <span class="audit-mono" title="${escapeHtml(dst)}">${escapeHtml(dst)}</span>
        <span class="min-w-0">
          <span class="audit-site-tag ${siteKnown ? "" : "unknown"}"
                title="${escapeHtml(siteTitle)}">${escapeHtml(site)}</span>
          <span class="audit-sub block audit-domain" title="${escapeHtml(domain || "未识别到域名")}">${escapeHtml(domain || "未识别")}</span>
        </span>
        <span class="audit-sub">${escapeHtml(formatBytes(flow.bytes))}<br>${num(flow.packets).toLocaleString()} 包</span>
        <span class="audit-desc" title="${escapeHtml(desc)}">${escapeHtml(desc)}</span>
      `;
    }

    function auditEmptyText(audit) {
      if (!audit || Object.keys(audit).length === 0) {
        return "抓包审计默认关闭，开启后实时展示五元组流量";
      }
      if (audit.error) return audit.error;
      if (!audit.available) return "scapy 未安装，流量审计不可用";
      if (audit?.running) {
        return state.audit.filter === "all"
          ? "抓包中，等待 TCP / UDP 流量…"
          : "当前筛选条件下暂无流量";
      }
      return "抓包审计默认关闭，开启后实时展示五元组流量";
    }

    // ---------------------------------------------------------------------
    // 正在访问 / App 时长 / 站点流量 Top
    // ---------------------------------------------------------------------
    const SITE_STATS_KEY = "system-monitor-site-stats-v1";
    const ACTIVE_SITE_WINDOW = 60;      // “正在访问”只统计最近 60 秒
    const MAX_SITE_STAT_ITEMS = 400;    // 站点统计上限，防止 localStorage 无限增长
    const MAX_FLOW_BYTES_ITEMS = 6000;  // 已统计 flow 上限，防止内存持续上涨

    // 站点图标规则：按站点名 / 域名关键词匹配；未命中时用名称首字 + 颜色生成。
    // 新增站点只要把关键词加到这里即可，不需要准备图片资源。
    const SITE_ICON_RULES = [
      { keys: ["哔哩哔哩", "bilibili", "b23.tv"], icon: "📺", color: "#fb7299" },
      { keys: ["油管", "youtube", "youtu.be"], icon: "▶", color: "#ff0033" },
      { keys: ["百度", "baidu"], icon: "🔍", color: "#3b82f6" },
      { keys: ["谷歌", "google"], icon: "🔍", color: "#34a853" },
      { keys: ["github"], icon: "🐙", color: "#8b949e" },
      { keys: ["gitee"], icon: "🦊", color: "#c71d23" },
      { keys: ["steam", "steampowered", "steamcommunity"], icon: "🎮", color: "#66c0f4" },
      { keys: ["epicgames", "epic"], icon: "🎮", color: "#c7c7c7" },
      { keys: ["mihoyo", "hoyoverse", "原神", "崩坏"], icon: "🎮", color: "#5b8def" },
      { keys: ["wegame", "腾讯游戏", "网易游戏", "netease"], icon: "🎮", color: "#ef4444" },
      { keys: ["抖音", "douyin"], icon: "🎵", color: "#111827" },
      { keys: ["tiktok"], icon: "🎵", color: "#25f4ee" },
      { keys: ["快手", "kuaishou"], icon: "🎬", color: "#ff5000" },
      { keys: ["小红书", "xiaohongshu", "xhscdn"], icon: "📕", color: "#ff2442" },
      { keys: ["微博", "weibo"], icon: "🔥", color: "#e6162d" },
      { keys: ["知乎", "zhihu"], icon: "💡", color: "#0084ff" },
      { keys: ["微信", "weixin", "wechat"], icon: "💬", color: "#07c160" },
      { keys: ["腾讯", "qq.com", "tencent"], icon: "🐧", color: "#12b7f5" },
      { keys: ["钉钉", "dingtalk"], icon: "📌", color: "#3296fa" },
      { keys: ["淘宝", "taobao"], icon: "🛒", color: "#ff5000" },
      { keys: ["天猫", "tmall"], icon: "🛍", color: "#e4393c" },
      { keys: ["京东", "jd.com"], icon: "🛍", color: "#e1251b" },
      { keys: ["苹果", "apple", "icloud", "appstore"], icon: "", color: "#6b7280" },
      { keys: ["netflix"], icon: "🎬", color: "#e50914" },
      { keys: ["telegram", "t.me"], icon: "✈", color: "#229ed9" },
      { keys: ["openai", "chatgpt"], icon: "🤖", color: "#10a37f" },
      { keys: ["微软", "microsoft", "outlook", "msn"], icon: "🪟", color: "#0078d4" },
      { keys: ["cloudflare"], icon: "☁", color: "#f38020" },
      { keys: ["亚马逊", "amazon"], icon: "🛒", color: "#ff9900" },
      { keys: ["阿里云", "aliyun", "aliyuncs"], icon: "☁", color: "#ff6a00" },
      { keys: ["腾讯云", "tencentcloud"], icon: "☁", color: "#00a4ff" },
      { keys: ["spotify"], icon: "🎧", color: "#1db954" },
      { keys: ["discord"], icon: "🎮", color: "#5865f2" },
      { keys: ["twitch"], icon: "🎮", color: "#9146ff" },
      { keys: ["推特", "twitter", "x.com"], icon: "𝕏", color: "#e7e9ea" }
    ];
    const SITE_FALLBACK_COLORS = [
      "#34d399", "#22d3ee", "#60a5fa", "#a78bfa", "#f472b6",
      "#fbbf24", "#fb923c", "#2dd4bf", "#818cf8", "#f87171"
    ];

    function siteIconMeta(site, domain = "") {
      const name = String(site || "未知站点");
      const haystack = `${name} ${domain}`.toLowerCase();
      for (const rule of SITE_ICON_RULES) {
        if (rule.keys.some((key) => haystack.includes(String(key).toLowerCase()))) {
          return { icon: rule.icon || name.slice(0, 1), color: rule.color };
        }
      }
      let hash = 0;
      for (let i = 0; i < name.length; i += 1) {
        hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
      }
      return {
        icon: name === "未知站点" ? "?" : name.slice(0, 1),
        color: SITE_FALLBACK_COLORS[hash % SITE_FALLBACK_COLORS.length]
      };
    }

    function formatDurationShort(seconds) {
      const total = Math.max(0, num(seconds));
      if (total >= 3600) return `${(total / 3600).toFixed(1)} 小时`;
      if (total >= 60) return `${Math.round(total / 60)} 分钟`;
      return `${Math.round(total)} 秒`;
    }

    // ---- 本地持久化 ------------------------------------------------------
    function loadSiteStats() {
      if (state.siteStats.loaded) return;
      state.siteStats.loaded = true;
      try {
        const raw = localStorage.getItem(SITE_STATS_KEY);
        if (raw) {
          const data = JSON.parse(raw);
          if (data && typeof data === "object") {
            if (data.sites && typeof data.sites === "object") {
              state.siteStats.sites = data.sites;
            }
            if (data.flowBytes && typeof data.flowBytes === "object") {
              state.siteStats.flowBytes = data.flowBytes;
            }
          }
        }
      } catch (_error) {
        // localStorage 不可用或数据损坏时，从空白统计开始。
      }

      // 清洗异常值，避免旧版本 / 手工修改的数据把图表撑坏。
      Object.keys(state.siteStats.sites).forEach((name) => {
        const item = state.siteStats.sites[name];
        if (!item || typeof item !== "object") {
          delete state.siteStats.sites[name];
          return;
        }
        item.seconds = Math.max(0, num(item.seconds));
        item.bytes = Math.max(0, num(item.bytes));
        item.firstSeen = Math.max(0, num(item.firstSeen));
        item.lastSeen = Math.max(0, num(item.lastSeen));
      });
      state.siteStats.lastTick = Date.now() / 1000;
      state.siteStats.lastSaved = 0;
    }

    function saveSiteStats(force = false) {
      const now = Date.now();
      if (!force && now - state.siteStats.lastSaved < 4000) return;
      state.siteStats.lastSaved = now;
      try {
        localStorage.setItem(SITE_STATS_KEY, JSON.stringify({
          v: 1,
          updatedAt: now,
          sites: state.siteStats.sites,
          flowBytes: state.siteStats.flowBytes
        }));
      } catch (_error) {
        // 隐私模式 / 空间不足时忽略，页面功能不受影响。
      }
    }

    function ensureSiteStat(site) {
      const name = String(site || "未知站点");
      let item = state.siteStats.sites[name];
      if (!item) {
        // 超过上限时淘汰最久未活跃的站点，保证 localStorage 有界。
        const names = Object.keys(state.siteStats.sites);
        if (names.length >= MAX_SITE_STAT_ITEMS) {
          let oldestName = names[0];
          let oldest = Infinity;
          names.forEach((key) => {
            const seen = num(state.siteStats.sites[key]?.lastSeen);
            if (seen < oldest) {
              oldest = seen;
              oldestName = key;
            }
          });
          delete state.siteStats.sites[oldestName];
        }
        item = { seconds: 0, bytes: 0, firstSeen: 0, lastSeen: 0 };
        state.siteStats.sites[name] = item;
      }
      return item;
    }

    function trimFlowBytes() {
      const keys = Object.keys(state.siteStats.flowBytes);
      if (keys.length <= MAX_FLOW_BYTES_ITEMS) return;
      for (let i = 0; i < keys.length - MAX_FLOW_BYTES_ITEMS + 1000; i += 1) {
        delete state.siteStats.flowBytes[keys[i]];
      }
    }

    /**
     * 累计站点活跃时长与流量。
     * - 时长：按快照间隔累加，单次最多 5 秒，避免切后台后一次性加很多；
     * - 流量：对每个 flow id 只累加“本次字节 - 上次字节”的增量，刷新后用
     *   flowBytes 去重，不会把同一 flow 重复计入。
     */
    function trackSiteTraffic(flows, running) {
      const now = Date.now() / 1000;
      const lastTick = num(state.siteStats.lastTick, now);
      const delta = Math.min(5, Math.max(0, now - lastTick));
      state.siteStats.lastTick = now;

      if (!running) return;

      const activeSites = new Map();
      flows.forEach((flow) => {
        if (!flow || !flow.id) return;
        const site = String(flow.site || "未知站点").trim() || "未知站点";
        const seen = num(flow.last_seen, 0);

        if (seen > 0 && now - seen <= ACTIVE_SITE_WINDOW) {
          activeSites.set(site, Math.max(num(activeSites.get(site)), seen));
        }

        const id = String(flow.id);
        const total = Math.max(0, num(flow.bytes));
        const previous = Math.max(0, num(state.siteStats.flowBytes[id]));
        if (total > previous) {
          const item = ensureSiteStat(site);
          item.bytes += total - previous;
          item.firstSeen = item.firstSeen || now;
          item.lastSeen = Math.max(item.lastSeen, seen || now);
          state.siteStats.flowBytes[id] = total;
        }
      });

      activeSites.forEach((_seen, site) => {
        if (delta <= 0) return;
        const item = ensureSiteStat(site);
        item.seconds = Math.min(30 * 24 * 3600, item.seconds + delta);
        item.firstSeen = item.firstSeen || now;
        item.lastSeen = now;
      });

      trimFlowBytes();
      saveSiteStats(false);
    }

    // ---- 正在访问 --------------------------------------------------------
    function collectVisitingSites(audit) {
      if (!audit?.running) return [];
      const now = Date.now() / 1000;
      const map = new Map();

      const consider = (flow) => {
        if (!flow || !flow.id) return;
        const seen = num(flow.last_seen, 0);
        if (!seen || now - seen > ACTIVE_SITE_WINDOW) return;
        const site = String(flow.site || "未知站点");
        const item = map.get(site) || {
          site,
          domain: "",
          lastSeen: 0,
          connections: 0,
          bytes: 0
        };
        item.lastSeen = Math.max(item.lastSeen, seen);
        item.connections += 1;
        item.bytes += Math.max(0, num(flow.bytes));
        if (!item.domain && flow.domain) item.domain = String(flow.domain);
        map.set(site, item);
      };

      state.audit.flows.forEach(consider);
      state.audit.pending.forEach(consider);

      return [...map.values()]
        .sort((a, b) => b.lastSeen - a.lastSeen)
        .slice(0, 24);
    }

    function renderVisiting(audit) {
      const grid = $("visitingGrid");
      const meta = $("visitingMeta");
      if (!grid) return;

      if (!audit?.running) {
        meta.textContent = audit?.error ? "审计异常" : "审计关闭";
        grid.innerHTML = `<div class="audit-empty">${escapeHtml(
          audit?.error ? "抓包未启动，无法获取正在访问的站点" : "审计关闭，开启流量审计后自动展示正在访问的站点"
        )}</div>`;
        return;
      }

      const items = collectVisitingSites(audit);
      meta.textContent = `${items.length} 个站点 · 最近 ${ACTIVE_SITE_WINDOW} 秒`;

      if (items.length === 0) {
        grid.innerHTML = '<div class="audit-empty">最近 60 秒暂无流量</div>';
        return;
      }

      const now = Date.now() / 1000;
      grid.innerHTML = items.map((item) => {
        const icon = siteIconMeta(item.site, item.domain);
        const ago = Math.max(0, Math.round(now - item.lastSeen));
        const agoText = ago <= 2 ? "正在访问" : `${ago}s 前`;
        const title = `${item.site}${item.domain ? " · " + item.domain : ""} · ${agoText}`;
        return `
          <div class="visit-item" title="${escapeHtml(title)}">
            <span class="visit-icon" style="background:${icon.color}1f;border-color:${icon.color}55;color:${icon.color}">${escapeHtml(icon.icon)}</span>
            <span class="visit-name">${escapeHtml(item.site)}</span>
            <span class="visit-meta">${escapeHtml(agoText)}</span>
          </div>
        `;
      }).join("");
    }

    // ---- App / 站点时长统计 ---------------------------------------------
    function siteStatsEntries() {
      return Object.keys(state.siteStats.sites)
        .map((name) => {
          const item = state.siteStats.sites[name] || {};
          return {
            name,
            seconds: Math.max(0, num(item.seconds)),
            bytes: Math.max(0, num(item.bytes)),
            lastSeen: Math.max(0, num(item.lastSeen))
          };
        })
        .sort((a, b) => b.seconds - a.seconds);
    }

    function renderAppDurationChart() {
      const canvas = $("appDurationChart");
      if (!canvas) return;

      const entries = siteStatsEntries().filter((item) => item.seconds >= 1);
      const empty = $("appDurationEmpty");
      const meta = $("appDurationMeta");
      const totalSeconds = entries.reduce((sum, item) => sum + item.seconds, 0);

      if (meta) {
        meta.textContent = `累计 ${formatDurationShort(totalSeconds)} · ${entries.length} 个站点`;
      }

      if (typeof Chart === "undefined" || entries.length === 0) {
        empty?.classList.remove("hide");
        if (charts.app) {
          charts.app.data.labels = [];
          charts.app.data.datasets[0].data = [];
          charts.app.update("none");
        }
        return;
      }
      empty?.classList.add("hide");

      const top = entries.slice(0, 7);
      const rest = entries.slice(7);
      const labels = top.map((item) => item.name);
      const data = top.map((item) => Math.max(1, Math.round(item.seconds)));
      const restSeconds = rest.reduce((sum, item) => sum + item.seconds, 0);
      if (restSeconds >= 1) {
        labels.push("其他");
        data.push(Math.max(1, Math.round(restSeconds)));
      }
      const colors = labels.map((name) => (
        name === "其他" ? "#64748b" : siteIconMeta(name).color
      ));
      const palette = chartPalette();

      if (!charts.app) {
        charts.app = new Chart(canvas, {
          type: "doughnut",
          data: {
            labels,
            datasets: [{
              data,
              backgroundColor: colors,
              borderColor: "rgba(5, 10, 18, .55)",
              borderWidth: 2,
              hoverOffset: 4
            }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "62%",
            plugins: {
              legend: {
                position: "right",
                labels: {
                  color: palette.legend,
                  boxWidth: 8,
                  boxHeight: 8,
                  usePointStyle: true,
                  pointStyle: "circle",
                  padding: 9,
                  font: { size: 10 }
                }
              },
              tooltip: {
                backgroundColor: palette.tooltipBg,
                borderColor: palette.tooltipBorder,
                borderWidth: 1,
                titleColor: palette.tooltipTitle,
                bodyColor: palette.tooltipBody,
                callbacks: {
                  label: (context) => ` ${context.label}: ${formatDurationShort(context.parsed)}`
                }
              }
            }
          }
        });
      } else {
        charts.app.data.labels = labels;
        charts.app.data.datasets[0].data = data;
        charts.app.data.datasets[0].backgroundColor = colors;
        charts.app.update("none");
      }
    }

    // ---- 站点流量 Top ----------------------------------------------------
    function renderSiteTop() {
      const list = $("siteTopList");
      const meta = $("siteTopMeta");
      if (!list) return;

      const all = siteStatsEntries().filter((item) => item.bytes > 0).sort((a, b) => b.bytes - a.bytes);
      const totalBytes = all.reduce((sum, item) => sum + item.bytes, 0);
      if (meta) meta.textContent = `累计 ${formatBytes(totalBytes)}`;

      if (all.length === 0) {
        list.innerHTML = '<div class="audit-empty">暂无累计流量，开启审计后自动统计</div>';
        return;
      }

      const top = all.slice(0, 8);
      const maxBytes = top[0].bytes || 1;
      list.innerHTML = top.map((item, index) => {
        const icon = siteIconMeta(item.name);
        const width = Math.max(3, Math.round((item.bytes / maxBytes) * 100));
        const title = `${item.name} · ${formatBytes(item.bytes)} · 活跃 ${formatDurationShort(item.seconds)}`;
        return `
          <div class="site-top-row" title="${escapeHtml(title)}">
            <span class="site-top-rank">${index + 1}</span>
            <div class="site-top-main">
              <div class="site-top-head">
                <span class="site-top-name">${escapeHtml(item.name)}</span>
                <span class="site-top-bytes">${escapeHtml(formatBytes(item.bytes))}</span>
              </div>
              <div class="site-top-bar">
                <span style="width:${width}%;background:linear-gradient(90deg, ${icon.color}66, ${icon.color})"></span>
              </div>
            </div>
          </div>
        `;
      }).join("");
    }

    function renderSiteAnalytics(audit) {
      renderVisiting(audit);
      renderAppDurationChart();
      renderSiteTop();
    }

    function auditCategoryLabel(category) {
      return category === "proxy" ? "代理转发" : category === "local" ? "本机进程" : "其他";
    }

    // 返回当前搜索关键词（按空格分词，多个关键词需要同时命中）。
    function auditSearchTokens() {
      return String(state.audit.search || "")
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean);
    }

    function auditHasActiveFilter() {
      return Boolean(
        String(state.audit.search || "").trim() ||
        (state.audit.filter && state.audit.filter !== "all") ||
        state.audit.siteFilter
      );
    }

    /**
     * 前端过滤：类型 + 站点 + 多字段模糊搜索。
     * 只影响展示，不影响后端抓包和 WebSocket 推送。
     */
    function flowMatchesAuditFilters(flow, tokens) {
      const typeFilter = state.audit.filter || "all";
      if (typeFilter !== "all" && auditCategory(flow) !== typeFilter) return false;

      const siteFilter = state.audit.siteFilter || "";
      if (siteFilter && (flow.site || "未知站点") !== siteFilter) return false;

      if (!tokens || tokens.length === 0) return true;

      const category = auditCategory(flow);
      const haystack = [
        flow.src_ip,
        flow.src_port,
        flow.dst_ip,
        flow.dst_port,
        flow.client_ip,
        flow.client_port,
        flow.listen_port,
        flow.target_ip,
        flow.target_port,
        flow.process,
        flow.pid,
        flow.proto,
        flow.site,
        flow.domain,
        auditCategoryLabel(category),
        category === "proxy" ? "代理转发 代理 转发 外部" : category === "local" ? "本机进程 本机 本地" : "其他",
        flow.direction === "in" ? "入站" : flow.direction === "out" ? "出站" : "转发",
        flow.client_scope === "local" ? "本机客户端" : flow.client_scope === "external" ? "外部客户端" : "",
        flow.site_source === "sni" ? "sni tls" : flow.site_source === "dns" ? "dns" : ""
      ]
        .filter((value) => value !== undefined && value !== null && value !== "")
        .join(" ")
        .toLowerCase();

      return tokens.every((token) => haystack.includes(token));
    }

    function updateAuditFilterHint(matched, total) {
      const hint = $("auditFilterHint");
      if (!hint) return;
      hint.textContent = `${matched} / ${total}`;
      hint.classList.toggle("match", auditHasActiveFilter());
      hint.title = auditHasActiveFilter()
        ? "当前筛选命中条数 / 全部保留条数"
        : "当前全部条数";
    }

    // 按“首次出现时间”保留最新的 limit 条，避免前端缓存无限增长。
    function trimAuditFlowMap(map, limit) {
      if (map.size <= limit) return map;
      const kept = [...map.values()]
        .sort((a, b) => num(b.first_seen) - num(a.first_seen))
        .slice(0, limit);
      return new Map(kept.map((flow) => [String(flow.id), flow]));
    }

    function renderAuditTable() {
      const list = $("auditList");
      const audit = state.lastData?.traffic_audit || {};
      const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 16;
      const previousScrollTop = list.scrollTop;

      // 固定顺序：按 flow 的首次出现时间升序，新行只追加到底部。
      // 不再按 last_seen 每秒重排，避免正在查看的表格不断跳动。
      const allEntries = [...state.audit.flows.values()]
        .sort((a, b) => num(a.first_seen) - num(b.first_seen));

      // 检索 / 筛选只作用于前端展示，不改动 state.audit.flows 原始缓存。
      const tokens = auditSearchTokens();
      const matchedEntries = allEntries.filter((flow) => flowMatchesAuditFilters(flow, tokens));
      const maxLogs = Math.max(1, num(state.audit.maxLogs, 500));
      const entries = matchedEntries.slice(-maxLogs);

      updateAuditFilterHint(matchedEntries.length, allEntries.length);

      if (entries.length === 0) {
        state.audit.nodes.clear();
        const text = auditHasActiveFilter()
          ? "没有匹配当前检索 / 筛选条件的流量"
          : auditEmptyText(audit);
        list.innerHTML = `<div class="audit-empty">${escapeHtml(text)}</div>`;
        return;
      }

      const validIds = new Set();
      const nextNodes = [];

      entries.forEach((flow) => {
        const id = String(flow.id || "");
        if (!id) return;
        validIds.add(id);

        let node = state.audit.nodes.get(id);
        if (!node) {
          node = document.createElement("div");
          state.audit.nodes.set(id, node);
        }
        const category = auditCategory(flow);
        const signature = auditFlowSignature(flow);
        if (node.dataset.signature !== signature) {
          node.className = `audit-row ${category}`;
          node.innerHTML = buildAuditRowInner(flow);
          node.dataset.signature = signature;
        }
        nextNodes.push(node);
      });

      // 清理被过滤或超出最大条数的旧 DOM，防止页面节点无限增长。
      state.audit.nodes.forEach((_node, id) => {
        if (!validIds.has(id)) state.audit.nodes.delete(id);
      });

      // 顺序与节点都没变化时跳过 DOM 重排，降低浏览器 CPU。
      const currentNodes = Array.from(list.children);
      const sameOrder =
        currentNodes.length === nextNodes.length &&
        nextNodes.every((node, index) => currentNodes[index] === node);
      if (!sameOrder) {
        list.replaceChildren(...nextNodes);
        // 用户正在看中间内容时保持 scrollTop 不变；只有原本就在底部才跟随最新。
        if (nearBottom) {
          list.scrollTop = list.scrollHeight;
        } else {
          list.scrollTop = previousScrollTop;
        }
      }
    }

    function updateAuditIfaceSelect(interfaces) {
      const select = $("auditIface");
      if (!select) return;
      // 抓包网卡可以包含 lo：代理客户端 -> 本机代理经常走回环。
      const options = [{ value: "__all__", label: "全部网卡" }].concat(
        interfaces.map((iface) => ({
          value: String(iface.name),
          label: `${iface.name}${iface.is_loopback ? "（回环）" : ""}`
        }))
      );
      const signature = options.map((option) => option.value).join("\u0000");
      if (signature !== state.audit.ifaceSignature) {
        const previous = select.value || "__all__";
        select.innerHTML = "";
        options.forEach((option) => {
          const element = document.createElement("option");
          element.value = option.value;
          element.textContent = option.label;
          select.appendChild(element);
        });
        select.value = options.some((option) => option.value === previous) ? previous : "__all__";
        state.audit.ifaceSignature = signature;
      }
    }

    function renderOnlineClients(audit) {
      const online = audit.online_clients || {};
      const externalCount = Math.max(0, Math.round(num(online.count)));
      const localCount = Math.max(0, Math.round(num(online.local_count)));

      const card = $("kpiClients");
      const value = $("onlineClients");
      if (value) {
        value.innerHTML = `${externalCount}<span class="unit">人</span>`;
        value.className = `kpi-value ${audit.running ? "tone-ok" : "tone-idle"}`;
      }
      const localElement = $("onlineLocal");
      if (localElement) localElement.textContent = String(localCount);

      let level = "idle";
      let label = "关闭";
      if (audit.available === false) {
        level = "danger";
        label = "不可用";
      } else if (audit.running) {
        level = "ok";
        label = "统计中";
      } else if (audit.error) {
        level = "danger";
        label = "异常";
      }
      if (card) card.dataset.state = level;
      setStateBadge($("onlineClientsState"), level, label);

      const sub = $("onlineClientsSub");
      if (sub) {
        sub.textContent = audit.running
          ? `外部 ${externalCount} · 本机 ${localCount}`
          : audit.error
            ? "审计异常"
            : "审计关闭";
      }
    }

    // 用站点映射库 + 当前已抓到的站点，填充“站点快速筛选”下拉框。
    function populateAuditSiteFilter(audit) {
      const select = $("auditSiteFilter");
      if (!select) return;

      const configured = Array.isArray(audit?.site_map?.sites) ? audit.site_map.sites : [];
      const observed = [...state.audit.flows.values()].map((flow) => flow.site || "未知站点");
      const names = [...new Set([...configured, ...observed].filter(Boolean))]
        .sort((a, b) => a.localeCompare(b, "zh-CN"));
      const signature = names.join("\u0000");
      const current = state.audit.siteFilter || "";

      if (signature !== state.audit.sitesSignature) {
        state.audit.sitesSignature = signature;
        select.innerHTML = '<option value="">全部站点</option>' +
          names.map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`).join("");
        if (current && names.includes(current)) {
          select.value = current;
        } else {
          state.audit.siteFilter = "";
          select.value = "";
        }
      } else if (select.value !== current) {
        select.value = current;
      }
    }

    function renderTrafficAudit(data) {
      const audit = data?.traffic_audit;
      if (!audit) return;
      const network = data?.network || {};
      const paused = Boolean(state.audit.paused);
      updateAuditIfaceSelect(network.interfaces || []);

      // 首次收到快照时，用后端配置初始化“最大条数”，支持环境变量覆盖。
      if (!state.audit.initialized) {
        state.audit.initialized = true;
        const configured = clamp(num(audit.max_logs, 500), 50, 5000);
        state.audit.maxLogs = configured;
        const maxSelect = $("auditMaxLogs");
        if (maxSelect) {
          const value = String(configured);
          if (![...maxSelect.options].some((option) => option.value === value)) {
            const option = document.createElement("option");
            option.value = value;
            option.textContent = value;
            maxSelect.appendChild(option);
          }
          maxSelect.value = value;
        }
      }

      // ---- 状态 / 开关 / 错误提示 ----------------------------------------
      const available = audit.available !== false;
      const toggle = $("auditToggle");
      const statusBadge = $("auditState");
      const message = $("auditMessage");

      if (toggle) {
        toggle.disabled = !available || state.audit.toggling;
        if (!state.audit.toggling) toggle.checked = Boolean(audit.running);
      }

      let level = "idle";
      let label = "关闭";
      if (!available) {
        level = "danger";
        label = "不可用";
      } else if (audit.running) {
        level = "ok";
        label = "抓包中";
      } else if (audit.error) {
        level = "danger";
        label = "启动失败";
      }
      setStateBadge(statusBadge, level, label);

      if (message) {
        if (audit.error) {
          message.textContent = audit.error;
          message.className = "audit-message show error";
        } else {
          message.textContent = "";
          message.className = "audit-message";
        }
      }

      const ifaceSelect = $("auditIface");
      if (ifaceSelect) ifaceSelect.disabled = !available || Boolean(audit.running);

      // ---- 新会话 / 清空时同步清掉前端历史 --------------------------------
      const auditGenerationChanged =
        audit.generation !== null &&
        audit.generation !== undefined &&
        state.audit.generation !== null &&
        state.audit.generation !== undefined &&
        state.audit.generation !== audit.generation;
      if (
        audit.generation !== null &&
        audit.generation !== undefined &&
        state.audit.generation !== audit.generation
      ) {
        state.audit.generation = audit.generation;
        state.audit.flows.clear();
        state.audit.pending.clear();
        state.audit.nodes.clear();
        $("auditList").innerHTML = paused
          ? '<div class="audit-empty">审计历史已清空，点击“继续刷新”恢复实时展示</div>'
          : "";
        // 真正发生“清空 / 重开”时重置 flow 字节基线；首次打开页面不清，
        // 这样刷新后不会把仍在活跃的 flow 重复计入站点流量。
        if (auditGenerationChanged) {
          state.siteStats.flowBytes = {};
          state.siteStats.lastTick = Date.now() / 1000;
          saveSiteStats(true);
        }
      }

      // ---- 增量 upsert（同一五元组只更新，不重复插入） -------------------
      // 暂停时冻结表格：新 flow 先进入 pending 缓冲，继续刷新时一次性合并。
      const incoming = Array.isArray(audit.flows) ? audit.flows : [];
      const maxLogs = Math.max(50, num(state.audit.maxLogs, 500));

      // 站点统计与表格暂停无关：始终累计，保证“正在访问 / 时长 / Top”实时。
      loadSiteStats();
      trackSiteTraffic(incoming, Boolean(audit.running));

      if (paused) {
        incoming.forEach((flow) => {
          if (flow && flow.id) state.audit.pending.set(String(flow.id), flow);
        });
        state.audit.pending = trimAuditFlowMap(state.audit.pending, maxLogs);
      } else {
        // 恢复刷新：先合并暂停期间缓存的数据，避免时间线出现缺口。
        if (state.audit.pending.size > 0) {
          state.audit.pending.forEach((flow, id) => state.audit.flows.set(id, flow));
          state.audit.pending.clear();
        }
        incoming.forEach((flow) => {
          if (flow && flow.id) state.audit.flows.set(String(flow.id), flow);
        });
        state.audit.flows = trimAuditFlowMap(state.audit.flows, maxLogs);
      }

      // ---- 暂停按钮状态 --------------------------------------------------
      const pauseButton = $("auditPause");
      if (pauseButton) {
        pauseButton.textContent = paused ? "继续刷新" : "暂停刷新";
        pauseButton.classList.toggle("active", paused);
      }
      const pauseHint = $("auditPauseHint");
      if (pauseHint) {
        pauseHint.textContent = paused ? "已暂停 · 新数据已缓存" : "";
        pauseHint.classList.toggle("match", paused);
      }

      // ---- 统计数字 ------------------------------------------------------
      const stats = audit.stats || {};
      const proxyCount = [...state.audit.flows.values()]
        .filter((flow) => auditCategory(flow) === "proxy").length;
      $("auditFlowCount").textContent = num(stats.flow_count).toLocaleString();
      $("auditProxyCount").textContent = proxyCount.toLocaleString();
      $("auditPacketCount").textContent = num(stats.total_packets).toLocaleString();
      $("auditByteCount").textContent = formatBytes(stats.total_bytes);

      renderOnlineClients(audit);
      renderSiteAnalytics(audit);
      if (!paused) {
        populateAuditSiteFilter(audit);
        renderAuditTable();
      }
    }

    function renderProcesses(data) {
      const processes = Array.isArray(data?.processes) ? data.processes : [];
      const list = $("procList");
      const machine = data?.machine || {};
      const logical = Math.max(1, num(data?.cpu?.logical_cores, machine.cpu_cores_logical || 1));
      const processInterval = num(data?.meta?.process_interval, 5);
      $("procMeta").textContent = `${processes.length} 项 · 全机 ${logical} 逻辑核 · ${formatSeconds(processInterval)}刷新`;

      if (processes.length === 0) {
        list.innerHTML = '<div class="py-5 text-[11px] text-slate-600">暂无进程数据（可能权限不足，或正在建立采样基线）</div>';
        return;
      }

      const maxPercent = Math.max(1, ...processes.map((process) => num(process.cpu_percent)));
      list.innerHTML = processes.map((process, index) => {
        const percent = Math.max(0, num(process.cpu_percent));
        const level = percent >= state.thresholds.cpu ? "danger" : percent >= state.thresholds.cpu * 0.6 ? "warn" : "ok";
        const width = clamp((percent / maxPercent) * 100, 0, 100);
        return `
          <div class="proc-row">
            <span class="proc-rank">${index + 1}</span>
            <span class="proc-name" title="${escapeHtml(process.name)}">${escapeHtml(process.name)}</span>
            <span class="proc-pid">${escapeHtml(process.pid)}</span>
            <div class="proc-meter">
              <div class="meter thin"><i class="${level}" style="width:${width}%"></i></div>
              <span class="pct tone-${level}">${percent.toFixed(1)}%</span>
            </div>
          </div>
        `;
      }).join("");
    }

    function renderDashboard(data, withCharts = true) {
      if (!data) return;
      state.lastData = data;
      const label = sampleLabel(data.timestamp);

      updateSamplingInfo(data);
      renderSummary(data);
      renderCpuCores(data);
      renderMachine(data);
      renderDisks(data);
      renderNetworkDetails(data);
      renderInterfacePanel(data);
      renderTrafficAudit(data);
      renderProcesses(data);

      if (withCharts) renderCharts(data, label);

      $("lastUpdate").textContent = new Date().toLocaleTimeString("zh-CN", { hour12: false });
      $("sampleMs").textContent = `${num(data?.meta?.sample_ms).toFixed(1)} ms`;
    }

    // ---------------------------------------------------------------------
    // WebSocket 实时连接（不使用 setInterval 轮询接口）
    // ---------------------------------------------------------------------
    function setConnection(mode, text) {
      const badge = $("connBadge");
      if (!badge) return;
      badge.className = "conn-badge" + (mode === "live" ? " live" : mode === "offline" ? " offline" : "");
      $("connText").textContent = text;
      state.connected = mode === "live";
    }

    function scheduleReconnect() {
      if (state.reconnectTimer) return;
      const attempt = state.reconnectAttempt++;
      const delay = Math.min(8000, Math.round(1000 * Math.pow(1.7, attempt)));
      setConnection("offline", `连接断开 · ${Math.ceil(delay / 1000)}s 后重连`);
      state.reconnectTimer = window.setTimeout(() => {
        state.reconnectTimer = null;
        connectSocket();
      }, delay);
    }

    function connectSocket() {
      if (!("WebSocket" in window)) {
        setConnection("offline", "浏览器不支持 WebSocket");
        return;
      }

      if (state.socket && (state.socket.readyState === WebSocket.OPEN || state.socket.readyState === WebSocket.CONNECTING)) {
        return;
      }

      if (state.reconnectTimer) {
        window.clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
      }

      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${protocol}//${window.location.host}/ws`;
      setConnection("connecting", "正在连接");

      let socket;
      try {
        socket = new WebSocket(url);
      } catch (_error) {
        scheduleReconnect();
        return;
      }
      state.socket = socket;

      socket.onopen = () => {
        if (state.socket !== socket) return;
        state.reconnectAttempt = 0;
        setConnection("live", "实时推送中");
      };

      socket.onmessage = (event) => {
        if (state.socket !== socket) return;
        try {
          const data = JSON.parse(event.data);
          renderDashboard(data, true);
        } catch (error) {
          console.error("解析监控数据失败：", error);
        }
      };

      socket.onerror = () => {
        try {
          socket.close();
        } catch (_error) {
          // 忽略关闭异常，onclose 会负责重连。
        }
      };

      socket.onclose = () => {
        if (state.socket !== socket) return;
        state.socket = null;
        state.connected = false;
        scheduleReconnect();
      };
    }

    // ---------------------------------------------------------------------
    // 时钟、阈值设置与交互
    // ---------------------------------------------------------------------
    function updateClock() {
      const now = new Date();
      $("clock").textContent = now.toLocaleTimeString("zh-CN", { hour12: false });
      $("dateText").textContent = now.toLocaleDateString("zh-CN", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        weekday: "short"
      });
    }

    function refreshThresholdStyles() {
      if (!state.lastData) return;
      renderSummary(state.lastData);
      renderCpuCores(state.lastData);
      renderProcesses(state.lastData);
      renderNetworkDetails(state.lastData);
      renderInterfacePanel(state.lastData);
    }

    function readThresholdInput(input, fallback) {
      const value = Number(input.value);
      if (input.value.trim() === "" || !Number.isFinite(value)) return fallback;
      return clamp(Math.round(value), 50, 100);
    }

    function readNetThresholdInput(input, fallback) {
      const value = Number(input.value);
      if (input.value.trim() === "" || !Number.isFinite(value)) return fallback;
      return clamp(Math.round(value * 10) / 10, 0.1, 10000);
    }

    function updateThresholds() {
      state.thresholds.cpu = readThresholdInput($("cpuThreshold"), state.thresholds.cpu);
      state.thresholds.mem = readThresholdInput($("memThreshold"), state.thresholds.mem);
      state.thresholds.netSpeed = readNetThresholdInput($("netThreshold"), state.thresholds.netSpeed);
      saveThresholds();
      refreshThresholdStyles();
    }

    function normalizeThresholdInputs() {
      $("cpuThreshold").value = String(state.thresholds.cpu);
      $("memThreshold").value = String(state.thresholds.mem);
      $("netThreshold").value = String(state.thresholds.netSpeed);
    }

    function setupSettings() {
      normalizeThresholdInputs();

      $("cpuThreshold").addEventListener("input", updateThresholds);
      $("memThreshold").addEventListener("input", updateThresholds);
      $("netThreshold").addEventListener("input", updateThresholds);
      $("cpuThreshold").addEventListener("change", normalizeThresholdInputs);
      $("memThreshold").addEventListener("change", normalizeThresholdInputs);
      $("netThreshold").addEventListener("change", normalizeThresholdInputs);

      $("resetThresholds").addEventListener("click", () => {
        state.thresholds = { ...DEFAULT_THRESHOLDS };
        saveThresholds();
        normalizeThresholdInputs();
        refreshThresholdStyles();
      });

      $("settingsBtn").addEventListener("click", () => {
        const panel = $("settingsPanel");
        const isHidden = panel.classList.toggle("hidden");
        $("settingsBtn").setAttribute("aria-expanded", String(!isHidden));
      });

      $("netSelect").addEventListener("change", (event) => {
        state.selectedNet = event.target.value;
        renderNetworkChart();
        updateNetworkCurrentStats(state.lastData);
      });
    }

    // ---------------------------------------------------------------------
    // 流量审计交互
    // ---------------------------------------------------------------------
    async function postAudit(path) {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Accept": "application/json" }
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    }

    function applyAuditStatus(payload) {
      if (!state.lastData) return;
      state.lastData.traffic_audit = {
        ...(state.lastData.traffic_audit || {}),
        ...payload
      };
      renderTrafficAudit(state.lastData);
    }

    async function toggleAudit(enable) {
      if (state.audit.toggling) return;
      state.audit.toggling = true;
      const toggle = $("auditToggle");
      if (toggle) toggle.disabled = true;

      try {
        let url = enable ? "/api/audit/start" : "/api/audit/stop";
        if (enable) {
          const iface = $("auditIface")?.value || "__all__";
          const params = new URLSearchParams();
          if (iface !== "__all__") params.set("iface", iface);
          params.set("max_logs", String(state.audit.maxLogs));
          url += `?${params.toString()}`;
        }
        const payload = await postAudit(url);
        applyAuditStatus(payload);
        if (enable && !payload.running && toggle) {
          // 启动失败（通常是权限 / Npcap / scapy 缺失），立即恢复开关。
          toggle.checked = false;
        }
      } catch (error) {
        if (toggle) toggle.checked = !enable;
        const message = $("auditMessage");
        if (message) {
          message.textContent = `请求失败：${error.message}`;
          message.className = "audit-message show error";
        }
      } finally {
        state.audit.toggling = false;
        if (toggle) toggle.disabled = false;
        if (state.lastData) renderTrafficAudit(state.lastData);
      }
    }

    function setupSiteStats() {
      loadSiteStats();

      $("siteStatsReset")?.addEventListener("click", () => {
        const confirmed = window.confirm("确定清空本地保存的站点时长与流量统计？此操作不可恢复。");
        if (!confirmed) return;

        // 用当前活跃 flow 的字节数作为新基线：重置后只统计之后的增量，
        // 不会因为同一批连接还在传输而立刻把旧流量加回来。
        const baseline = {};
        const remember = (flow) => {
          if (flow && flow.id) baseline[String(flow.id)] = Math.max(0, num(flow.bytes));
        };
        state.audit.flows.forEach(remember);
        state.audit.pending.forEach(remember);

        state.siteStats.sites = {};
        state.siteStats.flowBytes = baseline;
        state.siteStats.lastTick = Date.now() / 1000;
        saveSiteStats(true);
        if (state.lastData) {
          renderSiteAnalytics(state.lastData.traffic_audit || {});
        } else {
          renderAppDurationChart();
          renderSiteTop();
        }
      });

      // 关闭 / 刷新页面前保存一次，尽量减少未落盘的数据。
      const flush = () => saveSiteStats(true);
      window.addEventListener("beforeunload", flush);
      window.addEventListener("pagehide", flush);
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "hidden") flush();
      });
    }

    function setupAudit() {
      const toggle = $("auditToggle");
      toggle?.addEventListener("change", () => {
        toggleAudit(Boolean(toggle.checked));
      });

      // 筛选变化后重建 DOM 引用并立即重绘（纯前端，不请求后端）。
      const applyAuditFilters = () => {
        state.audit.nodes.clear();
        renderAuditTable();
      };

      const syncSearchClear = () => {
        const clear = $("auditSearchClear");
        if (clear) clear.classList.toggle("show", Boolean(state.audit.search));
      };

      const searchInput = $("auditSearch");
      searchInput?.addEventListener("input", () => {
        // 实时检索：每输入一个字符就过滤，不需要回车。
        state.audit.search = searchInput.value || "";
        syncSearchClear();
        applyAuditFilters();
      });

      $("auditSearchClear")?.addEventListener("click", () => {
        state.audit.search = "";
        if (searchInput) {
          searchInput.value = "";
          searchInput.focus();
        }
        syncSearchClear();
        applyAuditFilters();
      });

      $("auditTypeFilter")?.addEventListener("change", (event) => {
        state.audit.filter = event.target.value || "all";
        applyAuditFilters();
      });

      $("auditSiteFilter")?.addEventListener("change", (event) => {
        state.audit.siteFilter = event.target.value || "";
        applyAuditFilters();
      });

      // 一键清空搜索并重置所有筛选条件。
      $("auditFilterReset")?.addEventListener("click", () => {
        state.audit.search = "";
        state.audit.filter = "all";
        state.audit.siteFilter = "";
        if (searchInput) searchInput.value = "";
        const typeSelect = $("auditTypeFilter");
        if (typeSelect) typeSelect.value = "all";
        const siteSelect = $("auditSiteFilter");
        if (siteSelect) siteSelect.value = "";
        syncSearchClear();
        applyAuditFilters();
      });

      // 暂停 / 继续表格刷新：暂停时冻结表格内容与滚动位置，便于静态查看。
      $("auditPause")?.addEventListener("click", () => {
        state.audit.paused = !state.audit.paused;
        if (state.lastData) {
          renderTrafficAudit(state.lastData);
        } else {
          const button = $("auditPause");
          if (button) {
            button.textContent = state.audit.paused ? "继续刷新" : "暂停刷新";
            button.classList.toggle("active", state.audit.paused);
          }
        }
      });

      $("auditScrollLatest")?.addEventListener("click", () => {
        const list = $("auditList");
        list.scrollTo({ top: list.scrollHeight, behavior: "smooth" });
      });

      $("auditMaxLogs")?.addEventListener("change", async (event) => {
        state.audit.maxLogs = clamp(Math.round(num(event.target.value, 500)), 50, 5000);

        // 前端立即裁剪，避免等待后端下一帧。
        state.audit.flows = trimAuditFlowMap(state.audit.flows, state.audit.maxLogs);
        state.audit.pending = trimAuditFlowMap(state.audit.pending, state.audit.maxLogs);
        state.audit.nodes.clear();
        renderAuditTable();

        try {
          const payload = await postAudit(`/api/audit/config?max_logs=${state.audit.maxLogs}`);
          applyAuditStatus(payload);
        } catch (_error) {
          // 后端不可达时保留前端设置，不阻塞页面。
        }
      });

      $("auditClear")?.addEventListener("click", async () => {
        state.audit.flows.clear();
        state.audit.pending.clear();
        state.audit.nodes.clear();
        // 清空时自动恢复刷新，否则暂停状态下会停留在“正在清空…”。
        state.audit.paused = false;
        $("auditList").innerHTML = '<div class="audit-empty">正在清空…</div>';
        try {
          const payload = await postAudit("/api/audit/clear");
          state.audit.generation = payload.generation ?? state.audit.generation;
          applyAuditStatus(payload);
          if (state.lastData) renderTrafficAudit(state.lastData);
        } catch (error) {
          const message = $("auditMessage");
          if (message) {
            message.textContent = `清空失败：${error.message}`;
            message.className = "audit-message show error";
          }
        }
      });
    }

    function init() {
      updateClock();
      window.setInterval(updateClock, 1000);
      setupTheme();
      setupSettings();
      setupSiteStats();
      setupAudit();
      connectSocket();
    }

    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init, { once: true });
    } else {
      init();
    }
  })();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 启动入口
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # 监听 0.0.0.0，局域网其他设备可通过 http://本机IP:8000 访问。
    # 生产/长期运行时可考虑使用 systemd、nssm 或计划任务托管。
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info",
    )
