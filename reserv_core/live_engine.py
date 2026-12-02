"""
Движок «Живого сжатия» (Вариант задачи 2 — `reserv-live`) — Этап 6 плана.
Реализует:
1. Строгий регулятор ресурсов и простоя (`ResourceAndIdleGovernor`):
   - Сжатие выполняется ТОЛЬКО при `CPU < 50%` (предохранительный порог `45.0%`, вход с гистерезисом `42.0%`)
     И неактивности пользователя `>= 15 минут` (`900 с`).
   - Кооперативное вытеснение (`PreemptionToken`) с задержкой остановки `< 50 мс` и сохранением чекпоинта.
2. Динамический планировщик «От холодных папок к теплым» (`DirectoryAgingTree` + `ColdFirstPriorityQueue`):
   - В иерархии из множества папок и подпапок (например, 20 папок с подпапками) обход всегда начинается
     с папки, файлы в которой менялись давнее всего (`min T_own(d)`), и идет к папкам с более свежими изменениями.
   - При добавлении/изменении/удалении файла в любой папке `d*` ее метка `T_own(d*)` мгновенно обновляется,
     папка `d*` перемещается в конец очереди за O(log |D|), а воркер переключается на следующую самую «холодную» папку.
"""

from __future__ import annotations

import ctypes
import heapq
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import blake3
import psutil

from reserv_core.crypto import CIPHER_NONE, CIPHER_XCHACHA20_POLY1305
from reserv_core.engine import BackupStats, OneShotBackupCoordinator


# ============================================================================
# Состояния конечного автомата регулятора (Governor FSM States)
# ============================================================================
GOV_STATE_MONITORING = "MONITORING"
GOV_STATE_ELIGIBLE_WARMUP = "ELIGIBLE_WARMUP"
GOV_STATE_ACTIVE_COMPRESSING = "ACTIVE_COMPRESSING"
GOV_STATE_PAUSED_USER_ACTIVE = "PAUSED_USER_ACTIVE"
GOV_STATE_PAUSED_HIGH_CPU = "PAUSED_HIGH_CPU"


class _OsIdleProbe:
    """
    Кроссплатформенный детектор активности пользователя на уровне ОС:
    - Windows: Win32 GetLastInputInfo + GetTickCount (с защитой от 49.7-дневного переполнения);
    - macOS: CoreGraphics CGEventSourceSecondsSinceLastEventType;
    - Linux: X11 XScreenSaverQueryInfo, Wayland D-Bus IdleMonitor / ScreenSaver,
      а также подсчёт HID-прерываний в /proc/interrupts.
    """

    def __init__(self) -> None:
        self._win_user32: Any = None
        self._win_kernel32: Any = None
        self._win_lii_cls: Any = None
        self._win_prev_dw_time: Optional[int] = None
        self._win_last_change_mono: Optional[float] = None

        self._mac_cg: Any = None

        self._x11_lib: Any = None
        self._xss_lib: Any = None
        self._x11_display: Any = None
        self._x11_root: Any = None
        self._x11_info: Any = None
        self._x11_failed: bool = False

        self._dbus_last_probe_mono: float = 0.0
        self._dbus_cached_idle_sec: Optional[float] = None
        self._dbus_unavailable_until_mono: float = 0.0

        self._hid_prev_irq_sum: Optional[int] = None

    def close(self) -> None:
        if self._x11_display and self._x11_lib:
            try:
                if self._x11_info:
                    self._x11_lib.XFree(self._x11_info)
                self._x11_lib.XCloseDisplay(self._x11_display)
            except Exception:
                pass
            self._x11_display = None
            self._x11_info = None

    def _probe_windows(self) -> Optional[Tuple[float, str]]:
        if sys.platform != "win32":
            return None
        try:
            if self._win_user32 is None:
                class LASTINPUTINFO(ctypes.Structure):
                    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint32)]

                self._win_lii_cls = LASTINPUTINFO
                self._win_user32 = ctypes.windll.user32  # type: ignore[attr-defined]
                self._win_kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
                self._win_kernel32.GetTickCount.restype = ctypes.c_uint32

            lii = self._win_lii_cls()
            lii.cbSize = ctypes.sizeof(self._win_lii_cls)
            if not self._win_user32.GetLastInputInfo(ctypes.byref(lii)):
                return None

            tick32 = int(self._win_kernel32.GetTickCount())
            dw_time = int(lii.dwTime)
            delta_ms = (tick32 - dw_time) & 0xFFFFFFFF
            delta_sec = delta_ms / 1000.0
            now_mono = time.monotonic()

            if self._win_prev_dw_time is None or dw_time != self._win_prev_dw_time:
                self._win_prev_dw_time = dw_time
                self._win_last_change_mono = now_mono - delta_sec

            idle_sec = max(0.0, now_mono - (self._win_last_change_mono or now_mono))
            return (idle_sec, "win32_getlastinputinfo")
        except Exception:
            return None

    def _probe_macos(self) -> Optional[Tuple[float, str]]:
        if sys.platform != "darwin":
            return None
        try:
            if self._mac_cg is None:
                for path in (
                    "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
                    "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices",
                ):
                    if os.path.exists(path):
                        lib = ctypes.CDLL(path)
                        fn = lib.CGEventSourceSecondsSinceLastEventType
                        fn.argtypes = [ctypes.c_int32, ctypes.c_uint32]
                        fn.restype = ctypes.c_double
                        self._mac_cg = lib
                        break
            if self._mac_cg is None:
                return None
            # kCGEventSourceStateCombinedSessionState = 0, kCGAnyInputEventType = 0xFFFFFFFF
            idle_sec = float(self._mac_cg.CGEventSourceSecondsSinceLastEventType(0, 0xFFFFFFFF))
            if idle_sec < 0.0:
                return None
            return (idle_sec, "macos_cgevent")
        except Exception:
            return None

    def _probe_linux_x11(self) -> Optional[Tuple[float, str]]:
        if not sys.platform.startswith("linux") or self._x11_failed or not os.environ.get("DISPLAY"):
            return None
        try:
            if self._x11_display is None:
                class XScreenSaverInfo(ctypes.Structure):
                    _fields_ = [
                        ("window", ctypes.c_ulong),
                        ("state", ctypes.c_int),
                        ("kind", ctypes.c_int),
                        ("til_or_since", ctypes.c_ulong),
                        ("idle", ctypes.c_ulong),
                        ("eventMask", ctypes.c_ulong),
                    ]

                self._x11_lib = ctypes.CDLL("libX11.so.6")
                self._xss_lib = ctypes.CDLL("libXss.so.1")
                self._x11_lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
                self._x11_lib.XOpenDisplay.restype = ctypes.c_void_p
                self._x11_lib.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
                self._x11_lib.XDefaultRootWindow.restype = ctypes.c_ulong
                self._x11_lib.XFree.argtypes = [ctypes.c_void_p]
                self._x11_lib.XCloseDisplay.argtypes = [ctypes.c_void_p]
                self._xss_lib.XScreenSaverAllocInfo.restype = ctypes.POINTER(XScreenSaverInfo)
                self._xss_lib.XScreenSaverQueryInfo.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_ulong,
                    ctypes.POINTER(XScreenSaverInfo),
                ]
                self._xss_lib.XScreenSaverQueryInfo.restype = ctypes.c_int

                dpy = self._x11_lib.XOpenDisplay(None)
                if not dpy:
                    self._x11_failed = True
                    return None
                info = self._xss_lib.XScreenSaverAllocInfo()
                if not info:
                    self._x11_lib.XCloseDisplay(dpy)
                    self._x11_failed = True
                    return None
                self._x11_display = dpy
                self._x11_root = self._x11_lib.XDefaultRootWindow(dpy)
                self._x11_info = info

            ok = self._xss_lib.XScreenSaverQueryInfo(self._x11_display, self._x11_root, self._x11_info)
            if not ok:
                return None
            return (max(0.0, float(self._x11_info.contents.idle) / 1000.0), "linux_x11_xss")
        except Exception:
            self._x11_failed = True
            return None

    def _probe_linux_dbus(self) -> Optional[Tuple[float, str]]:
        if not sys.platform.startswith("linux"):
            return None
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return None
        now_mono = time.monotonic()
        if now_mono < self._dbus_unavailable_until_mono:
            return None
        if (now_mono - self._dbus_last_probe_mono) < 2.0 and self._dbus_cached_idle_sec is not None:
            elapsed = max(0.0, now_mono - self._dbus_last_probe_mono)
            return (self._dbus_cached_idle_sec + elapsed, "linux_dbus_idle")

        gdbus = shutil.which("gdbus")
        if not gdbus:
            self._dbus_unavailable_until_mono = now_mono + 60.0
            return None

        queries = (
            (
                "org.gnome.Mutter.IdleMonitor",
                "/org/gnome/Mutter/IdleMonitor/Core",
                "org.gnome.Mutter.IdleMonitor.GetIdletime",
                0.001,
            ),
            (
                "org.freedesktop.ScreenSaver",
                "/org/freedesktop/ScreenSaver",
                "org.freedesktop.ScreenSaver.GetSessionIdleTime",
                0.001,
            ),
        )
        for dest, obj_path, method, scale in queries:
            try:
                res = subprocess.run(
                    [gdbus, "call", "--session", "--dest", dest, "--object-path", obj_path, "--method", method],
                    capture_output=True,
                    text=True,
                    timeout=0.15,
                    check=False,
                )
                if res.returncode == 0 and res.stdout:
                    digits = "".join(ch for ch in res.stdout if ch.isdigit())
                    if digits:
                        idle_val = float(int(digits)) * scale
                        self._dbus_last_probe_mono = now_mono
                        self._dbus_cached_idle_sec = idle_val
                        return (idle_val, "linux_dbus_idle")
            except Exception:
                continue

        self._dbus_unavailable_until_mono = now_mono + 60.0
        return None

    def poll_hid_interrupt_activity(self) -> bool:
        """Возвращает True, если с прошлого опроса выросли аппаратные HID/клавиатура/мышь прерывания."""
        if not sys.platform.startswith("linux") or not os.path.isfile("/proc/interrupts"):
            return False
        try:
            irq_sum = 0
            hid_keywords = ("i8042", "keyboard", "mouse", "hid", "elan", "synaptics", "touchpad", "trackpoint")
            with open("/proc/interrupts", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    lower = line.lower()
                    if not any(kw in lower for kw in hid_keywords):
                        continue
                    parts = line.split(":", 1)
                    if len(parts) != 2:
                        continue
                    for tok in parts[1].split():
                        if tok.isdigit():
                            irq_sum += int(tok)
                        else:
                            break
            if irq_sum == 0:
                return False
            if self._hid_prev_irq_sum is None:
                self._hid_prev_irq_sum = irq_sum
                return False
            if irq_sum > self._hid_prev_irq_sum:
                self._hid_prev_irq_sum = irq_sum
                return True
            return False
        except Exception:
            return False

    def query_native_idle(self) -> Optional[Tuple[float, str]]:
        if sys.platform == "win32":
            return self._probe_windows()
        if sys.platform == "darwin":
            return self._probe_macos()
        if sys.platform.startswith("linux"):
            res = self._probe_linux_x11()
            if res is not None:
                return res
            return self._probe_linux_dbus()
        return None


@dataclass
class GovernorTelemetry:
    state: str
    cpu_usage_pct: float
    cpu_threshold_pct: float
    cpu_safety_ceiling_pct: float
    user_idle_sec: float
    required_idle_sec: float
    can_compress: bool
    reason: str
    simulation_override: Optional[str] = None
    idle_source: str = "app_activity"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "cpu_usage_pct": round(self.cpu_usage_pct, 2),
            "cpu_threshold_pct": round(self.cpu_threshold_pct, 2),
            "cpu_safety_ceiling_pct": round(self.cpu_safety_ceiling_pct, 2),
            "user_idle_sec": round(self.user_idle_sec, 1),
            "required_idle_sec": round(self.required_idle_sec, 1),
            "can_compress": self.can_compress,
            "reason": self.reason,
            "simulation_override": self.simulation_override,
            "idle_source": self.idle_source,
        }


class ResourceAndIdleGovernor:
    """
    Детектор системного простоя и загрузки ЦП (раздел 2 `04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md`).
    Жесткое условие работы:
        CPU_total < 50.0% (safety ceiling 45.0%, hysteresis entry <= 42.0%)
        AND User_Idle >= 900.0s (15 минут).
    Поддерживает реальный кроссплатформенный опрос ОС + события UI/CLI, а также симуляцию метрик.
    """

    def __init__(
        self,
        cpu_hard_limit_pct: float = 50.0,
        cpu_safety_ceiling_pct: float = 45.0,
        cpu_hysteresis_entry_pct: float = 42.0,
        required_idle_sec: float = 900.0,
    ) -> None:
        self.cpu_hard_limit_pct = cpu_hard_limit_pct
        self.cpu_safety_ceiling_pct = cpu_safety_ceiling_pct
        self.cpu_hysteresis_entry_pct = cpu_hysteresis_entry_pct
        self.required_idle_sec = required_idle_sec

        self._lock = threading.Lock()
        self._state = GOV_STATE_PAUSED_USER_ACTIVE
        self._ema_cpu: float = 12.0
        self._simulated_cpu_pct: Optional[float] = None
        self._simulated_idle_sec: Optional[float] = None
        # Начинаем с момента запуска (idle = 0 c), чтобы активный пользователь не получал
        # ложный статус ACTIVE_COMPRESSING до реального простоя >= 15 минут.
        self._last_input_ts: float = time.monotonic()
        self._last_idle_source: str = "app_activity"
        self._last_native_idle_sec: Optional[float] = None
        self._os_probe = _OsIdleProbe()
        psutil.cpu_percent(interval=None)

    def close(self) -> None:
        self._os_probe.close()

    def set_simulation_metrics(
        self,
        cpu_pct: Optional[float] = None,
        idle_sec: Optional[float] = None,
    ) -> GovernorTelemetry:
        with self._lock:
            self._simulated_cpu_pct = cpu_pct
            self._simulated_idle_sec = idle_sec
        return self.evaluate()

    def notify_user_activity(self, source: str = "app_activity") -> GovernorTelemetry:
        """Вызывается при любом событии ввода пользователя (мышь/клавиатура/UI)."""
        with self._lock:
            self._last_input_ts = time.monotonic()
            self._last_idle_source = source
            # Сбрасываем ручную фиксацию idle-симуляции, чтобы таймер простоя естественно
            # отсчитывал с 0 с до 900 с, а не залипал навечно на 0.0.
            self._simulated_idle_sec = None
            self._state = GOV_STATE_PAUSED_USER_ACTIVE
        return self.evaluate()

    def _probe_os_cpu_pct(self) -> float:
        if self._simulated_cpu_pct is not None:
            return float(self._simulated_cpu_pct)
        raw = psutil.cpu_percent(interval=None)
        alpha = 0.35
        self._ema_cpu = alpha * raw + (1.0 - alpha) * self._ema_cpu
        return self._ema_cpu

    def _probe_os_idle_sec(self) -> Tuple[float, str]:
        if self._simulated_idle_sec is not None:
            return (float(self._simulated_idle_sec), "simulation")

        now_mono = time.monotonic()
        if self._os_probe.poll_hid_interrupt_activity():
            self._last_input_ts = now_mono
            self._last_idle_source = "linux_hid_irq"

        app_idle_sec = max(0.0, now_mono - self._last_input_ts)
        native_probe = self._os_probe.query_native_idle()
        if native_probe is not None:
            native_idle_sec, native_src = native_probe
            if (
                self._last_native_idle_sec is not None
                and native_idle_sec + 1.0 < self._last_native_idle_sec
            ):
                self._last_input_ts = now_mono - native_idle_sec
                app_idle_sec = max(0.0, native_idle_sec)
            self._last_native_idle_sec = native_idle_sec

            if native_idle_sec <= app_idle_sec:
                return (native_idle_sec, native_src)
            return (app_idle_sec, self._last_idle_source)

        return (app_idle_sec, self._last_idle_source)

    def evaluate(self) -> GovernorTelemetry:
        with self._lock:
            cpu_pct = self._probe_os_cpu_pct()
            idle_sec, idle_source = self._probe_os_idle_sec()
            sim_tag = (
                "active_override"
                if (self._simulated_cpu_pct is not None or self._simulated_idle_sec is not None)
                else None
            )

            if idle_sec < self.required_idle_sec:
                self._state = GOV_STATE_PAUSED_USER_ACTIVE
                return GovernorTelemetry(
                    state=self._state,
                    cpu_usage_pct=cpu_pct,
                    cpu_threshold_pct=self.cpu_hard_limit_pct,
                    cpu_safety_ceiling_pct=self.cpu_safety_ceiling_pct,
                    user_idle_sec=idle_sec,
                    required_idle_sec=self.required_idle_sec,
                    can_compress=False,
                    reason=(
                        f"Пользователь активен (простой {idle_sec:.0f} с < {self.required_idle_sec:.0f} с [15 мин])"
                    ),
                    simulation_override=sim_tag,
                    idle_source=idle_source,
                )

            # Проверяем верхний предел ЦП (safety ceiling 45% / hard limit 50%)
            if self._state == GOV_STATE_ACTIVE_COMPRESSING:
                if cpu_pct >= self.cpu_safety_ceiling_pct:
                    self._state = GOV_STATE_PAUSED_HIGH_CPU
                    return GovernorTelemetry(
                        state=self._state,
                        cpu_usage_pct=cpu_pct,
                        cpu_threshold_pct=self.cpu_hard_limit_pct,
                        cpu_safety_ceiling_pct=self.cpu_safety_ceiling_pct,
                        user_idle_sec=idle_sec,
                        required_idle_sec=self.required_idle_sec,
                        can_compress=False,
                        reason=(
                            f"Загрузка ЦП превысила порог ({cpu_pct:.1f}% >= {self.cpu_safety_ceiling_pct:.1f}%)"
                        ),
                        simulation_override=sim_tag,
                        idle_source=idle_source,
                    )
            else:
                # Для входа из состояния паузы требуется гистерезис <= 42.0% (или < 45% при первичном старте)
                entry_limit = (
                    self.cpu_hysteresis_entry_pct
                    if self._state == GOV_STATE_PAUSED_HIGH_CPU
                    else self.cpu_safety_ceiling_pct
                )
                if cpu_pct >= entry_limit:
                    self._state = GOV_STATE_PAUSED_HIGH_CPU
                    return GovernorTelemetry(
                        state=self._state,
                        cpu_usage_pct=cpu_pct,
                        cpu_threshold_pct=self.cpu_hard_limit_pct,
                        cpu_safety_ceiling_pct=self.cpu_safety_ceiling_pct,
                        user_idle_sec=idle_sec,
                        required_idle_sec=self.required_idle_sec,
                        can_compress=False,
                        reason=(
                            f"Ожидание снижения загрузки ЦП ({cpu_pct:.1f}% >= порога {entry_limit:.1f}%)"
                        ),
                        simulation_override=sim_tag,
                        idle_source=idle_source,
                    )

            self._state = GOV_STATE_ACTIVE_COMPRESSING
            return GovernorTelemetry(
                state=self._state,
                cpu_usage_pct=cpu_pct,
                cpu_threshold_pct=self.cpu_hard_limit_pct,
                cpu_safety_ceiling_pct=self.cpu_safety_ceiling_pct,
                user_idle_sec=idle_sec,
                required_idle_sec=self.required_idle_sec,
                can_compress=True,
                reason=(
                    f"Разрешено: ЦП {cpu_pct:.1f}% < 50% и простой {idle_sec / 60.0:.1f} мин >= 15 мин"
                ),
                simulation_override=sim_tag,
                idle_source=idle_source,
            )


# ============================================================================
# Алгоритм «Cold-First» и дерево старения директорий (DirectoryAgingTree)
# ============================================================================
@dataclass
class DirtyFileRecord:
    abs_path: str
    rel_path: str
    size: int
    mtime_ns: int


@dataclass
class DirectoryNode:
    """
    Узел директории d в иерархии папок.
    Хранит:
    - `own_max_mtime_ns` (T_own(d)): максимальное время модификации среди необработанных файлов непосредственно в d
    - `subtree_max_mtime_ns` (T_sub(d)): максимальное время модификации во всем поддереве d
    - `dirty_files`: словарь необработанных (добавленных/измененных) файлов в d
    - `compressed_files`: количество уже сжатых файлов в d
    """

    dir_id: int
    abs_path: str
    rel_path: str
    depth: int
    own_max_mtime_ns: int = 0
    subtree_max_mtime_ns: int = 0
    dirty_files: Dict[str, DirtyFileRecord] = field(default_factory=dict)
    compressed_files: Dict[str, Tuple[int, int, str]] = field(default_factory=dict)  # rel_path -> (size, mtime_ns, blake3_hex)
    compressed_abs_paths: Dict[str, str] = field(default_factory=dict)  # rel_path -> abs_path
    status: str = "CLEAN"  # "COLD_QUEUED" | "COMPRESSING_NOW" | "WARM_DEFERRED" | "CLEAN"

    @property
    def dirty_bytes(self) -> int:
        return sum(f.size for f in self.dirty_files.values())

    @property
    def dirty_count(self) -> int:
        return len(self.dirty_files)

    def priority_key(self) -> Tuple[int, int, int, int]:
        """
        Ключ сортировки в min-heap `ColdFirstPriorityQueue` (раздел 3.2 `04_LIVE_ENGINE_AND_COLD_FIRST_SCHEDULER.md`):
            Key(d) = (T_own(d), -depth(d), -dirty_bytes(d), dir_id(d))
        Чем МЕНЬШЕ `T_own(d)` (то есть чем ДАВНЕЕ менялись файлы в папке), тем ВЫШЕ приоритет папки!
        При равенстве `T_own(d)` первыми сжимаются более глубокие вложенные подпапки (`-depth(d)`).
        """
        return (self.own_max_mtime_ns, -self.depth, -self.dirty_bytes, self.dir_id)

    def recompute_own_mtime(self) -> None:
        if self.dirty_files:
            self.own_max_mtime_ns = max(f.mtime_ns for f in self.dirty_files.values())
            if self.status == "CLEAN":
                self.status = "COLD_QUEUED"
        else:
            self.status = "CLEAN"

    def to_dict(self, rank: Optional[int] = None) -> Dict[str, Any]:
        now_ns = int(time.time() * 1e9)
        age_sec = max(0.0, (now_ns - self.own_max_mtime_ns) / 1e9) if self.own_max_mtime_ns > 0 else 0.0
        return {
            "dir_id": self.dir_id,
            "rel_path": self.rel_path or "/",
            "abs_path": self.abs_path,
            "depth": self.depth,
            "own_max_mtime_ns": self.own_max_mtime_ns,
            "subtree_max_mtime_ns": self.subtree_max_mtime_ns or self.own_max_mtime_ns,
            "age_sec": round(age_sec, 1),
            "age_human": _format_age_human(age_sec),
            "dirty_count": self.dirty_count,
            "dirty_bytes": self.dirty_bytes,
            "compressed_count": len(self.compressed_files),
            "status": self.status,
            "cold_rank": rank,
        }


def _format_age_human(age_sec: float) -> str:
    if age_sec >= 86400:
        return f"{age_sec / 86400:.1f} дн. назад"
    if age_sec >= 3600:
        return f"{age_sec / 3600:.1f} ч. назад"
    if age_sec >= 60:
        return f"{age_sec / 60:.1f} мин. назад"
    return f"{age_sec:.0f} сек. назад"


class ColdFirstPriorityQueue:
    """
    Динамическая очередь с приоритетом (Indexed Min-Heap) для выбора следующей самой «холодной» папки.
    Обеспечивает:
    - Извлечение самой старой по времени изменений папки за O(log |D|).
    - Мгновенное перестроение при модификации/добавлении/удалении файла в любой папке d* за O(log |D|).
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.nodes_by_rel: Dict[str, DirectoryNode] = {}
        self.nodes_by_id: Dict[int, DirectoryNode] = {}
        self._next_id = 1
        self._heap: List[Tuple[Tuple[int, int, int, int], int, int]] = []
        self._entry_version: Dict[int, int] = {}
        self.deleted_tombstones: Set[str] = set()
        self.pending_tombstone_sync: bool = False
        self.priority_shift_events: List[Dict[str, Any]] = []

    def _recompute_subtree_mtimes(self) -> None:
        """Вычисляет T_sub(d) = max(T_own(d), max_{c in Children(d)} T_sub(c)) снизу вверх по глубине."""
        for node in self.nodes_by_id.values():
            node.subtree_max_mtime_ns = node.own_max_mtime_ns
        for node in sorted(self.nodes_by_id.values(), key=lambda x: x.depth, reverse=True):
            if node.rel_path:
                parent_rel = os.path.dirname(node.rel_path).replace("\\", "/").strip("/")
                parent = self.nodes_by_rel.get(parent_rel)
                if parent is not None and node.subtree_max_mtime_ns > parent.subtree_max_mtime_ns:
                    parent.subtree_max_mtime_ns = node.subtree_max_mtime_ns

    def get_or_create_dir(self, abs_dir: str, rel_dir: str) -> DirectoryNode:
        norm_rel = rel_dir.replace("\\", "/").strip("/")
        with self._lock:
            if norm_rel in self.nodes_by_rel:
                return self.nodes_by_rel[norm_rel]
            depth = 0 if not norm_rel else len(norm_rel.split("/"))
            did = self._next_id
            self._next_id += 1
            node = DirectoryNode(
                dir_id=did,
                abs_path=abs_dir,
                rel_path=norm_rel,
                depth=depth,
            )
            self.nodes_by_rel[norm_rel] = node
            self.nodes_by_id[did] = node
            return node

    def _push_or_update_node(self, node: DirectoryNode) -> None:
        ver = self._entry_version.get(node.dir_id, 0) + 1
        self._entry_version[node.dir_id] = ver
        if node.dirty_count > 0:
            heapq.heappush(self._heap, (node.priority_key(), ver, node.dir_id))

    def scan_roots(
        self,
        source_paths: List[str],
        excluded_paths: Optional[Set[str]] = None,
    ) -> int:
        """
        Сканирует все указанные папки и вложенные подпапки, регистрируя каждую папку в `DirectoryAgingTree`
        и помещая папки с необработанными/измененными файлами в `ColdFirstPriorityQueue`.
        """
        excluded = excluded_paths or set()
        single_root = len(source_paths) == 1
        discovered_dirty = 0

        with self._lock:
            seen_rel_files: Set[str] = set()
            seen_rel_dirs: Set[str] = {""}
            used_base_prefixes: Set[str] = set()
            for src in source_paths:
                abs_src = os.path.abspath(src)
                real_src = os.path.realpath(abs_src)
                if not os.path.exists(real_src) or real_src in excluded:
                    continue

                if os.path.isfile(real_src):
                    st = os.stat(real_src)
                    base_fn = os.path.basename(abs_src)
                    rel_f = base_fn
                    if rel_f in seen_rel_files:
                        stem, ext_part = os.path.splitext(base_fn)
                        dup_idx = 2
                        while f"{stem}_{dup_idx}{ext_part}" in seen_rel_files:
                            dup_idx += 1
                        rel_f = f"{stem}_{dup_idx}{ext_part}"
                    seen_rel_files.add(rel_f)
                    dnode = self.get_or_create_dir(os.path.dirname(real_src), "")
                    prev_comp = dnode.compressed_files.get(rel_f)
                    if prev_comp is None or prev_comp[0] != st.st_size or prev_comp[1] != st.st_mtime_ns:
                        dnode.dirty_files[rel_f] = DirtyFileRecord(
                            abs_path=real_src,
                            rel_path=rel_f,
                            size=st.st_size,
                            mtime_ns=st.st_mtime_ns,
                        )
                        discovered_dirty += 1
                    dnode.recompute_own_mtime()
                    self._push_or_update_node(dnode)
                elif os.path.isdir(real_src):
                    if single_root:
                        base_prefix = ""
                    else:
                        raw_prefix = os.path.basename(abs_src.rstrip("/\\")) or "root"
                        base_prefix = raw_prefix
                        dup_dir_idx = 2
                        while base_prefix in used_base_prefixes:
                            base_prefix = f"{raw_prefix}_{dup_dir_idx}"
                            dup_dir_idx += 1
                        used_base_prefixes.add(base_prefix)
                    from collections import deque

                    dir_stack = deque([(real_src, base_prefix)])
                    while dir_stack:
                        cur_root, cur_rel = dir_stack.popleft()
                        real_root = os.path.realpath(cur_root)
                        if real_root in excluded:
                            continue
                        norm_rel_dir = cur_rel.strip("/")
                        seen_rel_dirs.add(norm_rel_dir)

                        dnode = self.get_or_create_dir(real_root, norm_rel_dir)
                        try:
                            with os.scandir(real_root) as it:
                                entries = sorted(it, key=lambda e: e.name)
                        except OSError:
                            continue

                        for entry in entries:
                            fn = entry.name
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    child_rel = f"{norm_rel_dir}/{fn}".strip("/") if norm_rel_dir else fn
                                    dir_stack.append((entry.path, child_rel))
                                elif entry.is_file(follow_symlinks=False):
                                    if fn.endswith(".rsvx") or fn.endswith(".rsvx.part"):
                                        continue
                                    real_fp = os.path.join(real_root, fn)
                                    if excluded and os.path.realpath(real_fp) in excluded:
                                        continue
                                    st = entry.stat(follow_symlinks=False)
                                    rel_fp = f"{norm_rel_dir}/{fn}".strip("/") if norm_rel_dir else fn
                                    seen_rel_files.add(rel_fp)
                                    self.deleted_tombstones.discard(rel_fp)

                                    prev_comp = dnode.compressed_files.get(rel_fp)
                                    if (
                                        prev_comp is None
                                        or prev_comp[0] != st.st_size
                                        or prev_comp[1] != st.st_mtime_ns
                                    ):
                                        dnode.dirty_files[rel_fp] = DirtyFileRecord(
                                            abs_path=real_fp,
                                            rel_path=rel_fp,
                                            size=st.st_size,
                                            mtime_ns=st.st_mtime_ns,
                                        )
                                        discovered_dirty += 1
                            except OSError:
                                continue
                        dnode.recompute_own_mtime()
                        self._push_or_update_node(dnode)

            # Обнаруживаем удаленные файлы (Tombstones) и удаленные директории
            for dnode in list(self.nodes_by_id.values()):
                for comp_rel in list(dnode.compressed_files.keys()):
                    if comp_rel not in seen_rel_files:
                        del dnode.compressed_files[comp_rel]
                        dnode.compressed_abs_paths.pop(comp_rel, None)
                        self.deleted_tombstones.add(comp_rel)
                        self.pending_tombstone_sync = True
                for dirty_rel in list(dnode.dirty_files.keys()):
                    if dirty_rel not in seen_rel_files:
                        del dnode.dirty_files[dirty_rel]
                        self.deleted_tombstones.add(dirty_rel)
                        self.pending_tombstone_sync = True
                        dnode.recompute_own_mtime()
                        self._push_or_update_node(dnode)
                if (
                    dnode.rel_path not in seen_rel_dirs
                    and not dnode.dirty_files
                    and not dnode.compressed_files
                ):
                    self.nodes_by_id.pop(dnode.dir_id, None)
                    self.nodes_by_rel.pop(dnode.rel_path, None)
                    self._entry_version.pop(dnode.dir_id, None)
            self._recompute_subtree_mtimes()

        return discovered_dirty

    def on_filesystem_event(
        self,
        event_type: str,  # "created" | "modified" | "deleted"
        abs_file_path: str,
        rel_dir: str,
        rel_file_path: str,
        mtime_ns: Optional[int] = None,
        size: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Обрабатывает событие изменения файловой системы в реальном времени (`CREATE`, `MODIFY`, `DELETE`).
        Мгновенно обновляет `T_own(d*)` и перестраивает очередь `ColdFirstPriorityQueue` за O(log |D|).
        """
        norm_dir = rel_dir.replace("\\", "/").strip("/")
        norm_file = rel_file_path.replace("\\", "/").strip("/")
        now_ns = mtime_ns if mtime_ns is not None else int(time.time() * 1e9)

        with self._lock:
            dnode = self.get_or_create_dir(os.path.dirname(abs_file_path), norm_dir)
            old_mtime = dnode.own_max_mtime_ns

            if event_type == "deleted":
                dnode.dirty_files.pop(norm_file, None)
                dnode.compressed_files.pop(norm_file, None)
                dnode.compressed_abs_paths.pop(norm_file, None)
                self.deleted_tombstones.add(norm_file)
                self.pending_tombstone_sync = True
                if dnode.dirty_files:
                    dnode.recompute_own_mtime()
                    dnode.status = "COLD_QUEUED"
                else:
                    # При удалении последнего грязного файла фиксируем событие модификации директории
                    dnode.own_max_mtime_ns = now_ns
                    dnode.status = "CLEAN"
            else:
                self.deleted_tombstones.discard(norm_file)
                actual_size = size
                actual_mtime = now_ns
                if actual_size is None and os.path.isfile(abs_file_path):
                    try:
                        st = os.stat(abs_file_path)
                        actual_size = st.st_size
                        actual_mtime = max(now_ns, st.st_mtime_ns)
                    except OSError:
                        actual_size = 0
                dnode.compressed_files.pop(norm_file, None)
                dnode.compressed_abs_paths.pop(norm_file, None)
                dnode.dirty_files[norm_file] = DirtyFileRecord(
                    abs_path=abs_file_path,
                    rel_path=norm_file,
                    size=actual_size or 0,
                    mtime_ns=actual_mtime,
                )
                dnode.recompute_own_mtime()
                dnode.status = "WARM_DEFERRED" if old_mtime > 0 and dnode.own_max_mtime_ns > old_mtime else "COLD_QUEUED"

            self._push_or_update_node(dnode)
            self._recompute_subtree_mtimes()

            shift_event = {
                "timestamp": time.time(),
                "event_type": event_type,
                "dir_rel_path": norm_dir or "/",
                "file_rel_path": norm_file,
                "old_mtime_ns": old_mtime,
                "new_mtime_ns": dnode.own_max_mtime_ns,
            }
            self.priority_shift_events.append(shift_event)
            if len(self.priority_shift_events) > 50:
                self.priority_shift_events = self.priority_shift_events[-50:]
            return shift_event

    def peek_coldest(self) -> Optional[DirectoryNode]:
        """Возвращает самую «холодную» папку с необработанными файлами без извлечения."""
        with self._lock:
            while self._heap:
                key, ver, did = self._heap[0]
                node = self.nodes_by_id.get(did)
                if (
                    node is None
                    or self._entry_version.get(did) != ver
                    or node.dirty_count == 0
                ):
                    heapq.heappop(self._heap)
                    continue
                return node
            return None

    def get_ordered_queue_snapshot(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Возвращает список папок, упорядоченный строго по алгоритму «Cold-First»:
        сначала папки с необработанными файлами от самых «холодных» (старых) к самым «теплым» (свежим),
        затем уже полностью сжатые (`CLEAN`) папки.
        """
        with self._lock:
            dirty_nodes = [n for n in self.nodes_by_id.values() if n.dirty_count > 0]
            clean_nodes = [n for n in self.nodes_by_id.values() if n.dirty_count == 0]
            dirty_nodes.sort(key=lambda n: n.priority_key())
            clean_nodes.sort(key=lambda n: (n.own_max_mtime_ns or (1 << 62), n.rel_path))

            result: List[Dict[str, Any]] = []
            for rank_idx, n in enumerate(dirty_nodes, start=1):
                if limit and len(result) >= limit:
                    break
                result.append(n.to_dict(rank=rank_idx))
            for n in clean_nodes:
                if limit and len(result) >= limit:
                    break
                result.append(n.to_dict(rank=None))
            return result


# ============================================================================
# Координатор «Живого сжатия» (LiveCompressionSession)
# ============================================================================
class LiveCompressionSession:
    """
    Управляет непрерывным фоновым («живым») сжатием иерархии папок в архив `.rsvx`:
    - Соблюдает жесткое ограничение `CPU < 50%` И `Idle >= 15 мин`.
    - Сжимает папки строго по очереди `ColdFirstPriorityQueue` (от самых старых изменений к самым свежим).
    - Мгновенно приостанавливает работу (`< 50 мс`) при активности пользователя или росте нагрузки ЦП.
    - При изменениях файлов на лету перестраивает приоритеты папок и синхронизирует `.rsvx`.
    """

    def __init__(
        self,
        task_id: str,
        source_paths: List[str],
        output_archive_path: str,
        password: Optional[str] = None,
        aead_cipher: int = CIPHER_XCHACHA20_POLY1305,
        solid_frame_size_mb: int = 16,
        governor: Optional[ResourceAndIdleGovernor] = None,
        force_bypass_governor: bool = False,
        on_state_change: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_progress: Optional[Callable[[str, float, Dict[str, Any]], None]] = None,
    ) -> None:
        self.task_id = task_id
        self.source_paths = [os.path.abspath(p) for p in source_paths]
        self.output_archive_path = os.path.abspath(output_archive_path)
        self.password = password
        self.aead_cipher = aead_cipher if password else CIPHER_NONE
        self.solid_frame_size_mb = max(1, int(solid_frame_size_mb))
        self.governor = governor or ResourceAndIdleGovernor()
        self.force_bypass_governor = bool(force_bypass_governor)
        self.queue = ColdFirstPriorityQueue()
        self.on_state_change = on_state_change
        self.on_progress = on_progress

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()

        self.batches_completed = 0
        self.current_compressing_dir: Optional[str] = None
        self.last_backup_stats: Optional[BackupStats] = None
        self.last_sync_ts: Optional[float] = None

        # Первичное сканирование дерева папок и построение очереди Cold-First
        self.rescan_filesystem()

    def set_force_bypass_governor(self, enabled: bool) -> None:
        """Включает или отключает принудительный обход условий Governor и мгновенно будит воркер."""
        self.force_bypass_governor = bool(enabled)
        self._wake_event.set()

    def rescan_filesystem(self) -> int:
        excluded = {
            os.path.realpath(self.output_archive_path),
            os.path.realpath(self.output_archive_path + ".part"),
        }
        return self.queue.scan_roots(self.source_paths, excluded_paths=excluded)

    def step_compress_coldest_folder(self, force_bypass_governor: bool = False) -> Dict[str, Any]:
        """
        Выполняет один атомарный шаг «живого сжатия»:
        1) Проверяет `ResourceAndIdleGovernor` (`CPU < 50% && Idle >= 15 min`);
        2) Берет самую «холодную» папку `d_coldest = queue.peek_coldest()`;
        3) Сжимает файлы этой папки с кооперативной проверкой прерывания (`PreemptionToken`),
           обновляя выходной архив `.rsvx` и переводя папку в статус `CLEAN`.
        """
        with self._lock:
            def _is_forced() -> bool:
                return bool(force_bypass_governor or self.force_bypass_governor)

            gov_tel = self.governor.evaluate()
            if not _is_forced() and not gov_tel.can_compress:
                return {
                    "executed": False,
                    "reason": gov_tel.reason,
                    "governor": gov_tel.to_dict(),
                    "force_bypass_governor": self.force_bypass_governor,
                    "cold_queue": self.queue.get_ordered_queue_snapshot(),
                }

            # Перед шагом синхронизируем состояние ФС (добавления, модификации, удаления)
            self.rescan_filesystem()
            with self.queue._lock:
                total_dirs = len(self.queue.nodes_by_id)
                remaining_dirty = sum(1 for n in self.queue.nodes_by_id.values() if n.dirty_count > 0)
            coldest = self.queue.peek_coldest()
            if coldest is None and not self.queue.pending_tombstone_sync:
                if self.on_progress and total_dirs > 0:
                    self.on_progress("completed", 1.0, {"clean_dirs": total_dirs, "total_dirs": total_dirs})
                return {
                    "executed": False,
                    "reason": "Все папки в иерархии уже сжаты и актуальны (0 грязных файлов)",
                    "governor": gov_tel.to_dict(),
                    "force_bypass_governor": self.force_bypass_governor,
                    "cold_queue": self.queue.get_ordered_queue_snapshot(),
                }

            processed_files_in_dir: List[str] = []
            staged_commits: List[Tuple[str, Tuple[int, int, str], DirtyFileRecord]] = []
            target_dir_rel = "/"
            preempted_reason: Optional[str] = None

            def _preemption_check() -> bool:
                nonlocal preempted_reason
                if self._stop_event.is_set():
                    preempted_reason = "Остановлено пользователем"
                    return True
                if not _is_forced():
                    g = self.governor.evaluate()
                    if not g.can_compress:
                        preempted_reason = g.reason
                        return True
                if coldest is not None and coldest.own_max_mtime_ns > target_dir_mtime_before:
                    preempted_reason = (
                        f"В папке {target_dir_rel or '/'} обнаружена модификация на лету — "
                        f"папка отложена в конец очереди"
                    )
                    return True
                return False

            target_dir_mtime_before = coldest.own_max_mtime_ns if coldest is not None else 0
            if coldest is not None:
                target_dir_rel = coldest.rel_path
                coldest.status = "COMPRESSING_NOW"
                self.current_compressing_dir = target_dir_rel or "/"

                # Хэшируем файлы самой холодной папки с проверкой прерывания до обновления архива
                for rel_f, df_rec in list(coldest.dirty_files.items()):
                    if _preemption_check():
                        coldest.status = "COLD_QUEUED"
                        self.current_compressing_dir = None
                        if self.on_progress and not self._stop_event.is_set():
                            done_now = max(0, total_dirs - remaining_dirty)
                            frac_now = (done_now / total_dirs) if total_dirs > 0 else 0.0
                            self.on_progress("waiting", frac_now, {"clean_dirs": done_now, "total_dirs": total_dirs})
                        return {
                            "executed": False,
                            "preempted": True,
                            "reason": preempted_reason,
                            "governor": self.governor.evaluate().to_dict(),
                            "force_bypass_governor": self.force_bypass_governor,
                            "cold_queue": self.queue.get_ordered_queue_snapshot(),
                        }
                    if os.path.isfile(df_rec.abs_path):
                        try:
                            with open(df_rec.abs_path, "rb") as rf:
                                b3_hex = blake3.blake3(rf.read()).hexdigest()
                            staged_commits.append((rel_f, (df_rec.size, df_rec.mtime_ns, b3_hex), df_rec))
                            processed_files_in_dir.append(rel_f)
                        except OSError:
                            pass

            # Собираем только уже сжатые файлы + подготовленные файлы текущей самой холодной папки
            included_abs_files: Set[str] = set()
            for dnode in self.queue.nodes_by_id.values():
                for comp_rel, comp_meta in dnode.compressed_files.items():
                    abs_c = dnode.compressed_abs_paths.get(comp_rel) or os.path.join(
                        dnode.abs_path, os.path.basename(comp_rel)
                    )
                    if os.path.isfile(abs_c):
                        included_abs_files.add(os.path.realpath(abs_c))
            for _, _, df_rec in staged_commits:
                if os.path.isfile(df_rec.abs_path):
                    included_abs_files.add(os.path.realpath(df_rec.abs_path))

            def _live_progress_cb(phase: str, fraction: float, details: Dict[str, Any]) -> None:
                if not self.on_progress:
                    return
                if total_dirs > 0:
                    done_before = max(0, total_dirs - remaining_dirty)
                    overall = min(
                        0.99 if remaining_dirty > 1 else 1.0,
                        (done_before + min(1.0, max(0.0, float(fraction)))) / total_dirs,
                    )
                    eff_phase = "compressing" if (phase == "completed" and remaining_dirty > 1) else phase
                    merged_details = dict(details or {})
                    merged_details["clean_dirs"] = done_before + (1 if phase == "completed" else 0)
                    merged_details["total_dirs"] = total_dirs
                    self.on_progress(eff_phase, overall, merged_details)
                else:
                    self.on_progress(phase, fraction, details)

            # Инкрементально синхронизируем обработанные папки в `.rsvx` архив с проверкой вытеснения
            coord = OneShotBackupCoordinator(
                solid_frame_size_mb=self.solid_frame_size_mb,
                enable_reflate=True,
                enable_dedup=True,
            )
            try:
                stats = coord.create_backup(
                    source_paths=self.source_paths,
                    output_archive_path=self.output_archive_path,
                    password=self.password,
                    aead_cipher=self.aead_cipher,
                    fast_kdf=True,
                    progress_cb=_live_progress_cb,
                    cancel_check=_preemption_check,
                    included_abs_files=included_abs_files,
                )
            except RuntimeError as cancel_exc:
                if coldest is not None:
                    coldest.status = "COLD_QUEUED"
                self.current_compressing_dir = None
                if self.on_progress and not self._stop_event.is_set():
                    done_now = max(0, total_dirs - remaining_dirty)
                    frac_now = (done_now / total_dirs) if total_dirs > 0 else 0.0
                    self.on_progress("waiting", frac_now, {"clean_dirs": done_now, "total_dirs": total_dirs})
                return {
                    "executed": False,
                    "preempted": True,
                    "reason": preempted_reason or str(cancel_exc),
                    "governor": self.governor.evaluate().to_dict(),
                    "force_bypass_governor": self.force_bypass_governor,
                    "cold_queue": self.queue.get_ordered_queue_snapshot(),
                }
            except Exception:
                if coldest is not None:
                    coldest.status = "COLD_QUEUED"
                self.current_compressing_dir = None
                if self.on_progress:
                    self.on_progress("error", 0.0, {})
                raise

            # Фиксируем перенос файлов из dirty в compressed только после успешной записи архива
            if coldest is not None:
                for rel_f, comp_meta, df_rec in staged_commits:
                    coldest.compressed_files[rel_f] = comp_meta
                    coldest.compressed_abs_paths[rel_f] = os.path.realpath(df_rec.abs_path)
                    coldest.dirty_files.pop(rel_f, None)
                coldest.recompute_own_mtime()
                self.queue._push_or_update_node(coldest)
                self.queue._recompute_subtree_mtimes()

            self.queue.pending_tombstone_sync = False
            self.last_backup_stats = stats
            self.batches_completed += 1
            self.last_sync_ts = time.time()
            self.current_compressing_dir = None

            if self.on_progress:
                with self.queue._lock:
                    total_after = len(self.queue.nodes_by_id)
                    dirty_after = sum(1 for n in self.queue.nodes_by_id.values() if n.dirty_count > 0)
                    clean_after = max(0, total_after - dirty_after)
                if dirty_after == 0:
                    self.on_progress(
                        "completed",
                        1.0,
                        {"clean_dirs": total_after, "total_dirs": total_after, "total_files": stats.total_files},
                    )
                else:
                    self.on_progress(
                        "compressing",
                        (clean_after / total_after) if total_after > 0 else 0.0,
                        {"clean_dirs": clean_after, "total_dirs": total_after, "total_files": stats.total_files},
                    )

            snapshot = self.get_status()
            if self.on_state_change:
                self.on_state_change(snapshot)

            return {
                "executed": True,
                "compressed_dir": target_dir_rel or "/",
                "processed_files": processed_files_in_dir,
                "batches_completed": self.batches_completed,
                "backup_stats": stats.to_dict(),
                "governor": self.governor.evaluate().to_dict(),
                "force_bypass_governor": self.force_bypass_governor,
                "cold_queue": self.queue.get_ordered_queue_snapshot(),
            }

    def start_background_worker(self, poll_interval_sec: float = 1.5) -> None:
        if self._thread and self._thread.is_alive():
            self._wake_event.set()
            return
        self._stop_event.clear()
        self._wake_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self._wake_event.clear()
                did_work = False
                try:
                    has_pending = (
                        self.queue.peek_coldest() is not None
                        or self.queue.pending_tombstone_sync
                    )
                    if has_pending:
                        effective_force = self.force_bypass_governor
                        can_run = effective_force or self.governor.evaluate().can_compress
                        if can_run:
                            res = self.step_compress_coldest_folder(force_bypass_governor=effective_force)
                            did_work = bool(res.get("executed"))
                        elif self.on_progress and not self._stop_event.is_set():
                            with self.queue._lock:
                                total_d = len(self.queue.nodes_by_id)
                                dirty_d = sum(1 for n in self.queue.nodes_by_id.values() if n.dirty_count > 0)
                                clean_d = max(0, total_d - dirty_d)
                            self.on_progress(
                                "waiting",
                                (clean_d / total_d) if total_d > 0 else 0.0,
                                {"clean_dirs": clean_d, "total_dirs": total_d},
                            )
                except Exception:
                    if self.on_progress:
                        self.on_progress("error", 0.0, {})
                has_more = self.queue.peek_coldest() is not None or self.queue.pending_tombstone_sync
                wait_sec = 0.05 if (did_work and self.force_bypass_governor and has_more) else poll_interval_sec
                self._wake_event.wait(wait_sec)

        self._thread = threading.Thread(target=_loop, name=f"reserv-live-{self.task_id}", daemon=True)
        self._thread.start()

    def stop_background_worker(self, timeout_sec: Optional[float] = 2.0) -> bool:
        """Останавливает polling worker; возвращает False, если он не завершился за timeout."""
        self._stop_event.set()
        self._wake_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout_sec)
        return not (self._thread and self._thread.is_alive())

    def get_summary(self, governor_dict: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Облегченный снимок статуса без пересборки массива cold_queue и повторного опроса ОС."""
        gov_dict = governor_dict if governor_dict is not None else self.governor.evaluate().to_dict()
        with self.queue._lock:
            nodes = list(self.queue.nodes_by_id.values())
            dirty_count = sum(1 for n in nodes if n.dirty_count > 0)
            total_dirs = len(nodes)
            clean_count = total_dirs - dirty_count
            coldest = self.queue.peek_coldest()
            next_coldest_dir = (coldest.rel_path or "/") if coldest is not None else None
            tombstones_count = len(self.queue.deleted_tombstones)
        return {
            "task_id": self.task_id,
            "source_paths": self.source_paths,
            "output_archive_path": self.output_archive_path,
            "governor": gov_dict,
            "force_bypass_governor": self.force_bypass_governor,
            "current_compressing_dir": self.current_compressing_dir,
            "batches_completed": self.batches_completed,
            "total_directories": total_dirs,
            "dirty_directories_count": dirty_count,
            "clean_directories_count": clean_count,
            "deleted_tombstones_count": tombstones_count,
            "next_coldest_dir": next_coldest_dir,
            "last_backup_stats": self.last_backup_stats.to_dict() if self.last_backup_stats else None,
            "last_sync_ts": self.last_sync_ts,
        }

    def get_status(self) -> Dict[str, Any]:
        gov = self.governor.evaluate()
        q_snap = self.queue.get_ordered_queue_snapshot()
        dirty_dirs = [d for d in q_snap if d["dirty_count"] > 0]
        clean_dirs = [d for d in q_snap if d["dirty_count"] == 0]
        return {
            "task_id": self.task_id,
            "source_paths": self.source_paths,
            "output_archive_path": self.output_archive_path,
            "governor": gov.to_dict(),
            "force_bypass_governor": self.force_bypass_governor,
            "current_compressing_dir": self.current_compressing_dir,
            "batches_completed": self.batches_completed,
            "total_directories": len(q_snap),
            "dirty_directories_count": len(dirty_dirs),
            "clean_directories_count": len(clean_dirs),
            "deleted_tombstones_count": len(self.queue.deleted_tombstones),
            "next_coldest_dir": dirty_dirs[0]["rel_path"] if dirty_dirs else None,
            "cold_queue": q_snap,
            "priority_shift_events": self.queue.priority_shift_events[-15:],
            "last_backup_stats": self.last_backup_stats.to_dict() if self.last_backup_stats else None,
            "last_sync_ts": self.last_sync_ts,
        }
