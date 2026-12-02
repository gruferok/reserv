"""
Персистентное хранилище задач, истории запусков и состояния планировщика SQLite WAL (`reserv-storage`),
а также генератор демонстрационных полигонов данных (включая иерархию из 20 папок с подпапками
и гетерогенный корпус всех 12 классов файлов).
"""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import math
import os
import sqlite3
import stat as stat_mod
import struct
import tarfile
import threading
import time
import uuid
import zlib
import zipfile
from typing import Any, Dict, Iterator, List, Optional, Tuple

_DEMO_WORKSPACE_LOCK = threading.Lock()
_DEMO_INITIALIZED_CACHE: Dict[Tuple[str, str], Dict[str, str]] = {}


class TaskStorage:
    """Потокобезопасное SQLite WAL хранилище задач и телеметрии RESERV."""

    def __init__(self, db_path: str) -> None:
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    task_mode TEXT NOT NULL CHECK (task_mode IN ('ONE_SHOT_MAX', 'LIVE_CONTINUOUS')),
                    source_paths_json TEXT NOT NULL,
                    output_archive_path TEXT NOT NULL,
                    has_password INTEGER NOT NULL DEFAULT 0,
                    password_secret TEXT,
                    aead_cipher TEXT NOT NULL DEFAULT 'XCHACHA20_POLY1305',
                    solid_block_size_mb INTEGER NOT NULL DEFAULT 16,
                    cpu_limit_pct REAL NOT NULL DEFAULT 50.0,
                    idle_min_seconds INTEGER NOT NULL DEFAULT 900,
                    force_compress INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'IDLE',
                    last_stats_json TEXT,
                    created_at_utc INTEGER NOT NULL,
                    updated_at_utc INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS task_runs (
                    run_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                    started_at_utc INTEGER NOT NULL,
                    finished_at_utc INTEGER,
                    uncompressed_bytes INTEGER NOT NULL DEFAULT 0,
                    compressed_bytes INTEGER NOT NULL DEFAULT 0,
                    compression_ratio REAL NOT NULL DEFAULT 1.0,
                    files_processed INTEGER NOT NULL DEFAULT 0,
                    dominant_chain_id TEXT,
                    status TEXT NOT NULL,
                    details_json TEXT
                );

                CREATE TABLE IF NOT EXISTS live_directory_aging (
                    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                    dir_rel_path TEXT NOT NULL,
                    own_max_mtime_ns INTEGER NOT NULL,
                    subtree_max_mtime_ns INTEGER NOT NULL,
                    dirty_files_count INTEGER NOT NULL DEFAULT 0,
                    dirty_bytes INTEGER NOT NULL DEFAULT 0,
                    last_compressed_gen INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (task_id, dir_rel_path)
                );
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(tasks)").fetchall()
            }
            if "force_compress" not in cols:
                conn.execute(
                    "ALTER TABLE tasks ADD COLUMN force_compress INTEGER NOT NULL DEFAULT 0"
                )
        if os.name != "nt" and os.path.isfile(self.db_path):
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def list_tasks(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tasks ORDER BY created_at_utc DESC"
            ).fetchall()
            return [self._row_to_task_dict(r) for r in rows]

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            return self._row_to_task_dict(row) if row else None

    def create_task(
        self,
        name: str,
        task_mode: str,
        source_paths: List[str],
        output_archive_path: str,
        password: Optional[str] = None,
        aead_cipher: str = "XCHACHA20_POLY1305",
        solid_block_size_mb: int = 16,
        cpu_limit_pct: float = 50.0,
        idle_min_seconds: int = 900,
        force_compress: bool = False,
        task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        tid = task_id or str(uuid.uuid4())
        now_ms = int(time.time() * 1000)
        abs_sources = [os.path.abspath(p) for p in source_paths]
        abs_output = os.path.abspath(output_archive_path)
        if not abs_output.endswith(".rsvx"):
            abs_output += ".rsvx"

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    id, name, task_mode, source_paths_json, output_archive_path,
                    has_password, password_secret, aead_cipher, solid_block_size_mb,
                    cpu_limit_pct, idle_min_seconds, force_compress, status, last_stats_json,
                    created_at_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'IDLE', NULL, ?, ?)
                """,
                (
                    tid,
                    name,
                    task_mode,
                    json.dumps(abs_sources),
                    abs_output,
                    1 if password else 0,
                    password,
                    aead_cipher,
                    solid_block_size_mb,
                    cpu_limit_pct,
                    idle_min_seconds,
                    1 if force_compress else 0,
                    now_ms,
                    now_ms,
                ),
            )
        return self.get_task(tid)  # type: ignore

    def update_task(self, task_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        existing = self.get_task(task_id)
        if not existing:
            return None

        allowed = {
            "name",
            "task_mode",
            "source_paths",
            "output_archive_path",
            "password",
            "aead_cipher",
            "solid_block_size_mb",
            "cpu_limit_pct",
            "idle_min_seconds",
            "force_compress",
            "status",
            "last_stats",
        }
        fields_sql: List[str] = []
        params: List[Any] = []

        for k, v in updates.items():
            if k not in allowed:
                continue
            if k == "source_paths":
                fields_sql.append("source_paths_json = ?")
                params.append(json.dumps([os.path.abspath(p) for p in v]))
            elif k == "output_archive_path":
                out_p = os.path.abspath(v)
                if not out_p.endswith(".rsvx"):
                    out_p += ".rsvx"
                fields_sql.append("output_archive_path = ?")
                params.append(out_p)
            elif k == "password":
                fields_sql.append("has_password = ?")
                params.append(1 if v else 0)
                fields_sql.append("password_secret = ?")
                params.append(v if v else None)
            elif k == "force_compress":
                fields_sql.append("force_compress = ?")
                params.append(1 if v else 0)
            elif k == "last_stats":
                fields_sql.append("last_stats_json = ?")
                params.append(json.dumps(v) if v is not None else None)
            else:
                fields_sql.append(f"{k} = ?")
                params.append(v)

        if not fields_sql:
            return existing

        fields_sql.append("updated_at_utc = ?")
        params.append(int(time.time() * 1000))
        params.append(task_id)

        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE tasks SET {', '.join(fields_sql)} WHERE id = ?",
                tuple(params),
            )
        return self.get_task(task_id)

    def delete_task(self, task_id: str, delete_archive_file: bool = False) -> bool:
        existing = self.get_task(task_id)
        if not existing:
            return False
        if delete_archive_file:
            for p_cand in (existing["output_archive_path"], existing["output_archive_path"] + ".part"):
                if os.path.isfile(p_cand):
                    try:
                        os.remove(p_cand)
                    except OSError:
                        pass
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        return True

    def record_task_run(
        self,
        task_id: str,
        uncompressed_bytes: int,
        compressed_bytes: int,
        compression_ratio: float,
        files_processed: int,
        dominant_chain_id: str,
        status: str,
        details: Dict[str, Any],
    ) -> str:
        run_id = str(uuid.uuid4())
        now_ms = int(time.time() * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO task_runs (
                    run_id, task_id, started_at_utc, finished_at_utc,
                    uncompressed_bytes, compressed_bytes, compression_ratio,
                    files_processed, dominant_chain_id, status, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    task_id,
                    now_ms,
                    now_ms,
                    uncompressed_bytes,
                    compressed_bytes,
                    compression_ratio,
                    files_processed,
                    dominant_chain_id,
                    status,
                    json.dumps(details),
                ),
            )
        return run_id

    def list_task_runs(self, task_id: Optional[str] = None, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if task_id:
                rows = conn.execute(
                    "SELECT * FROM task_runs WHERE task_id = ? ORDER BY started_at_utc DESC LIMIT ?",
                    (task_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM task_runs ORDER BY started_at_utc DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d.pop("details_json") or "{}")
                out.append(d)
            return out

    def get_internal_password(self, task_id: str) -> Optional[str]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT password_secret FROM tasks WHERE id = ?", (task_id,)
            ).fetchone()
            return row["password_secret"] if row else None

    def sync_live_directory_aging(
        self,
        task_id: str,
        queue_snapshot: List[Dict[str, Any]],
        generation: int = 0,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM live_directory_aging WHERE task_id = ?", (task_id,))
            rows = [
                (
                    task_id,
                    str(item.get("rel_path", "/")),
                    int(item.get("own_max_mtime_ns", 0)),
                    int(item.get("subtree_max_mtime_ns", 0)),
                    int(item.get("dirty_count", 0)),
                    int(item.get("dirty_bytes", 0)),
                    int(generation),
                )
                for item in queue_snapshot
            ]
            if rows:
                conn.executemany(
                    """
                    INSERT INTO live_directory_aging (
                        task_id, dir_rel_path, own_max_mtime_ns, subtree_max_mtime_ns,
                        dirty_files_count, dirty_bytes, last_compressed_gen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )

    def list_live_directory_aging(self, task_id: str) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_directory_aging WHERE task_id = ? ORDER BY own_max_mtime_ns ASC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _row_to_task_dict(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["source_paths"] = json.loads(d.pop("source_paths_json") or "[]")
        d["has_password"] = bool(d["has_password"])
        d["force_compress"] = bool(d.get("force_compress", 0))
        d.pop("password_secret", None)
        stats_raw = d.pop("last_stats_json", None)
        d["last_stats"] = json.loads(stats_raw) if stats_raw else None
        arch_p = d["output_archive_path"]
        try:
            st = os.stat(arch_p)
            is_file = stat_mod.S_ISREG(st.st_mode)
            d["archive_exists"] = is_file
            d["archive_size_bytes"] = st.st_size if is_file else 0
        except OSError:
            d["archive_exists"] = False
            d["archive_size_bytes"] = 0
        return d


# ============================================================================
# Генератор демонстрационных полигонов данных для проверки обоих вариантов задач
# ============================================================================
def _make_valid_png(width: int = 48, height: int = 48) -> bytes:
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        for x in range(width):
            r = (x * 5 + y * 3) & 0xFF
            g = (x * 2 + y * 7) & 0xFF
            b = (x * 9 + y * 2) & 0xFF
            raw_rows.extend((r, g, b, 255))

    def _chunk(ctype: bytes, cdata: bytes) -> bytes:
        crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        return struct.pack(">I", len(cdata)) + ctype + cdata + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_valid_stereo_wav(num_samples: int = 4096) -> bytes:
    pcm = bytearray()
    for i in range(num_samples):
        left = int(12000 * math.sin(2.0 * math.pi * i / 64.0))
        right = left + int(800 * math.cos(2.0 * math.pi * i / 32.0))
        pcm.extend(struct.pack("<hh", left, right))
    data_size = len(pcm)
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_size,
        b"WAVE",
        b"fmt ",
        16,
        1,  # PCM
        2,  # Stereo
        44100,
        44100 * 4,
        4,
        16,
        b"data",
        data_size,
    )
    return header + bytes(pcm)


def ensure_demo_workspace(base_dir: str, storage: TaskStorage) -> Dict[str, str]:
    """
    Создает два полноценных полигона данных в `workspace_data/`, если маркер или база задач отсутствуют.
    При повторных вызовах (включая нажатие «Обновить») выполняется за O(1) без повторного обхода ~170 путей на диске.
    """
    abs_base = os.path.abspath(base_dir)
    corpus_dir = os.path.join(abs_base, "heterogeneous_corpus")
    live_root_dir = os.path.join(abs_base, "live_20_folders_hierarchy")
    archives_dir = os.path.join(abs_base, "archives")
    restored_dir = os.path.join(abs_base, "restored_output")
    marker_path = os.path.join(abs_base, ".demo_workspace_ready")
    cache_key = (abs_base, os.path.abspath(storage.db_path))

    # Быстрый путь без блокировки при уже проинициализированном воркспейсе
    cached = _DEMO_INITIALIZED_CACHE.get(cache_key)
    if (
        cached is not None
        and os.path.isfile(marker_path)
        and os.path.isdir(corpus_dir)
        and os.path.isdir(live_root_dir)
        and os.path.isdir(archives_dir)
        and os.path.isdir(restored_dir)
    ):
        return dict(cached)

    with _DEMO_WORKSPACE_LOCK:
        cached = _DEMO_INITIALIZED_CACHE.get(cache_key)
        if (
            cached is not None
            and os.path.isfile(marker_path)
            and os.path.isdir(corpus_dir)
            and os.path.isdir(live_root_dir)
            and os.path.isdir(archives_dir)
            and os.path.isdir(restored_dir)
        ):
            return dict(cached)

        os.makedirs(abs_base, exist_ok=True)
        os.makedirs(corpus_dir, exist_ok=True)
        os.makedirs(live_root_dir, exist_ok=True)
        os.makedirs(archives_dir, exist_ok=True)
        os.makedirs(restored_dir, exist_ok=True)

        sentinel_corpus = os.path.join(corpus_dir, "docs", "architecture_specification_ru_en.md")
        sentinel_live = os.path.join(live_root_dir, "folder_20_age_9d", "index_20.md")
        disk_already_ready = (
            os.path.isfile(marker_path)
            and os.path.isfile(sentinel_corpus)
            and os.path.isfile(sentinel_live)
        )

        if not disk_already_ready:
            # 1. Наполняем гетерогенный корпус (Вариант задачи 1)
            for sub in ("docs", "src", "tables", "media", "binaries", "containers"):
                os.makedirs(os.path.join(corpus_dir, sub), exist_ok=True)

            txt_path = sentinel_corpus
            if not os.path.exists(txt_path):
                with open(txt_path, "w", encoding="utf-8") as f:
                    f.write(
                        (
                            "# Архитектура интеллектуального архиватора RESERV\n"
                            "Система резервного копирования анализирует энтропию Шеннона H0, условную марковскую "
                            "энтропию H1 и выбирает оптимальную цепочку сжатия без потерь (strict lossless).\n"
                            "The RESERV engine guarantees bit-exact restoration verified by 256-bit BLAKE3 hashes.\n\n"
                        )
                        * 120
                    )

            code_path = os.path.join(corpus_dir, "src", "scheduler_engine.rs")
            if not os.path.exists(code_path):
                with open(code_path, "w", encoding="utf-8") as f:
                    f.write(
                        (
                            "pub struct ColdFirstFolderNode {\n"
                            "    pub dir_id: u32,\n"
                            "    pub own_max_mtime_ns: i64,\n"
                            "    pub subtree_max_mtime_ns: i64,\n"
                            "    pub dirty_bytes: u64,\n"
                            "}\n"
                            "impl ColdFirstFolderNode {\n"
                            "    pub fn priority_key(&self) -> (i64, i32, i64, u32) {\n"
                            "        (self.own_max_mtime_ns, -1, -(self.dirty_bytes as i64), self.dir_id)\n"
                            "    }\n"
                            "}\n"
                        )
                        * 90
                    )

            csv_path = os.path.join(corpus_dir, "tables", "telemetry_metrics.csv")
            if not os.path.exists(csv_path):
                with open(csv_path, "w", encoding="utf-8") as f:
                    f.write("timestamp_utc,host_id,cpu_usage_pct,idle_seconds,chain_id,saved_bytes\n")
                    for i in range(600):
                        f.write(
                            f"2026-10-17T12:{i % 60:02d}:00Z,node-{(i % 8) + 1:02d},"
                            f"{14.5 + (i % 20) * 0.8:.2f},{900 + i * 5},CHAIN_{(i % 10) + 1:02d},{65536 + i * 128}\n"
                        )

            ndjson_path = os.path.join(corpus_dir, "tables", "audit_events.ndjson")
            if not os.path.exists(ndjson_path):
                with open(ndjson_path, "w", encoding="utf-8") as f:
                    for i in range(300):
                        f.write(
                            json.dumps(
                                {
                                    "event_id": i + 1,
                                    "service": "reserv-daemon",
                                    "status": "OK",
                                    "folder": f"folder_{(i % 20) + 1:02d}",
                                    "ratio": round(3.45 + (i % 7) * 0.12, 3),
                                }
                            )
                            + "\n"
                        )

            png_path = os.path.join(corpus_dir, "media", "dashboard_diagram.png")
            if not os.path.exists(png_path):
                with open(png_path, "wb") as f:
                    f.write(_make_valid_png(48, 48))

            wav_path = os.path.join(corpus_dir, "media", "notification_chime_stereo.wav")
            if not os.path.exists(wav_path):
                with open(wav_path, "wb") as f:
                    f.write(_make_valid_stereo_wav(4096))

            elf_path = os.path.join(corpus_dir, "binaries", "synthetic_x86_64_module.elf")
            if not os.path.exists(elf_path):
                elf_buf = bytearray(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + struct.pack("<HH", 2, 0x3E))
                for i in range(1200):
                    elf_buf.extend(b"\x55\x48\x89\xE5\xE8")
                    elf_buf.extend(struct.pack("<i", 4096 - i * 5))
                    elf_buf.extend(b"\x0F\x84")
                    elf_buf.extend(struct.pack("<i", 2048 - i * 7))
                with open(elf_path, "wb") as f:
                    f.write(bytes(elf_buf))

            zip_path = os.path.join(corpus_dir, "containers", "project_bundle.zip")
            if not os.path.exists(zip_path):
                with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                    zf.writestr(
                        "manifest.json",
                        json.dumps({"bundle": "reserv-nested-demo", "version": "1.0.0", "items": list(range(100))}, indent=2),
                    )
                    zf.writestr(
                        "notes/summary.txt",
                        "Вложенный файл внутри ZIP-контейнера, который деконструируется через CHAIN_10 Reflate!\n" * 60,
                    )

            targz_path = os.path.join(corpus_dir, "containers", "logs_snapshot.tar.gz")
            if not os.path.exists(targz_path):
                tar_io = io.BytesIO()
                with tarfile.open(fileobj=tar_io, mode="w") as tf:
                    payload = ("2026-10-17 INFO [reserv-live] Cold-first folder compression completed.\n" * 80).encode("utf-8")
                    ti = tarfile.TarInfo("var/log/reserv_daemon.log")
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))
                with open(targz_path, "wb") as f:
                    f.write(gzip.compress(tar_io.getvalue(), compresslevel=6))

            # 2. Наполняем иерархию из 20 папок с вложенными подпапками и разными временами модификации (Вариант задачи 2)
            now_ts = time.time()
            for folder_idx in range(1, 21):
                days_ago = (21 - folder_idx) * 9.0
                folder_mtime = now_ts - (days_ago * 86400.0)
                top_folder_name = f"folder_{folder_idx:02d}_age_{int(days_ago)}d"
                top_folder_path = os.path.join(live_root_dir, top_folder_name)

                for sub_idx, sub_name in enumerate(("01_reports", "02_datasets", "03_configs"), start=1):
                    sub_path = os.path.join(top_folder_path, sub_name)
                    os.makedirs(sub_path, exist_ok=True)
                    sub_mtime = folder_mtime - (sub_idx * 1800.0)

                    f_path = os.path.join(sub_path, f"module_{folder_idx:02d}_{sub_name}.txt")
                    if not os.path.exists(f_path):
                        with open(f_path, "w", encoding="utf-8") as wf:
                            wf.write(
                                f"Каталог #{folder_idx:02d} ({top_folder_name}) / Подпапка {sub_name}\n"
                                f"Возраст последнего изменения: ~{days_ago:.1f} дней назад.\n"
                                + ("Данные для инкрементального фонового Solid-сжатия по алгоритму Cold-First.\n" * 25)
                            )
                        os.utime(f_path, (sub_mtime, sub_mtime))
                        os.utime(sub_path, (sub_mtime, sub_mtime))

                top_readme = os.path.join(top_folder_path, f"index_{folder_idx:02d}.md")
                if not os.path.exists(top_readme):
                    with open(top_readme, "w", encoding="utf-8") as wf:
                        wf.write(
                            f"# Папка #{folder_idx:02d}: {top_folder_name}\n"
                            + ("Описание модуля и контрольные суммы сегментов.\n" * 20)
                        )
                    os.utime(top_readme, (folder_mtime, folder_mtime))
                    os.utime(top_folder_path, (folder_mtime, folder_mtime))

            with open(marker_path, "w", encoding="utf-8") as mf:
                mf.write("1\n")

        # Регистрируем 2 демонстрационные задачи в SQLite, если список задач пуст
        existing_tasks = storage.list_tasks()
        result_paths: Dict[str, str] = {
            "corpus_dir": corpus_dir,
            "live_root_dir": live_root_dir,
            "archives_dir": archives_dir,
            "restored_dir": restored_dir,
        }
        if not existing_tasks:
            t1 = storage.create_task(
                name="1. Максимальное сжатие корпуса (Все типы + Вложенные архивы)",
                task_mode="ONE_SHOT_MAX",
                source_paths=[corpus_dir],
                output_archive_path=os.path.join(archives_dir, "heterogeneous_corpus_max.rsvx"),
                password=None,
                solid_block_size_mb=16,
            )
            t2 = storage.create_task(
                name="2. Живое сжатие: Иерархия из 20 папок и подпапок (Cold-First)",
                task_mode="LIVE_CONTINUOUS",
                source_paths=[live_root_dir],
                output_archive_path=os.path.join(archives_dir, "live_20_folders_cold_first.rsvx"),
                password=None,
                solid_block_size_mb=16,
                cpu_limit_pct=50.0,
                idle_min_seconds=900,
            )
            result_paths["one_shot_task_id"] = t1["id"]
            result_paths["live_task_id"] = t2["id"]

        _DEMO_INITIALIZED_CACHE[cache_key] = dict(result_paths)
        return result_paths
