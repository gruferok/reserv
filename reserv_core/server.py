"""
Веб-сервер управления задачами, аналитики цепочек сжатия и распаковки архивов (`reserv-daemon`) — Этап 7 плана.
Предоставляет полный REST API + WebSocket поток телеметрии и раздает веб-панель управления `ui/index.html`.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import os
import threading
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from reserv_core.analyzer import IntelligentContentAnalyzer, SimilaritySolidClusterer
from reserv_core.codecs import CANONICAL_CHAINS
from reserv_core.engine import OneShotBackupCoordinator, RestoreCoordinator
from reserv_core.format_spec import (
    CIPHER_AES256_GCM,
    CIPHER_NONE,
    CIPHER_XCHACHA20_POLY1305,
)
from reserv_core.live_engine import LiveCompressionSession, ResourceAndIdleGovernor
from reserv_core.storage import TaskStorage, ensure_demo_workspace

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_configured_data_dir = os.environ.get("RESERV_DATA_DIR")
if _configured_data_dir:
    _configured_data_dir = os.path.expandvars(os.path.expanduser(_configured_data_dir))
    WORKSPACE_DATA_DIR = os.path.abspath(
        _configured_data_dir
        if os.path.isabs(_configured_data_dir)
        else os.path.join(REPO_ROOT, _configured_data_dir)
    )
else:
    WORKSPACE_DATA_DIR = os.path.join(REPO_ROOT, "workspace_data")
DB_PATH = os.path.join(WORKSPACE_DATA_DIR, "reserv_state.sqlite3")
UI_HTML_PATH = os.path.join(REPO_ROOT, "ui", "index.html")

storage = TaskStorage(DB_PATH)
demo_paths = {} # Will be populated in bootstrap
global_governor = ResourceAndIdleGovernor(
    cpu_hard_limit_pct=50.0,
    cpu_safety_ceiling_pct=45.0,
    cpu_hysteresis_entry_pct=42.0,
    required_idle_sec=900.0,
)
live_sessions: Dict[str, LiveCompressionSession] = {}
ws_clients: List[WebSocket] = []
task_progress: Dict[str, Dict[str, Any]] = {}
_task_progress_lock = threading.RLock()
_active_task_runs: set[str] = set()
_active_task_runs_lock = threading.Lock()
_TASK_PROGRESS_LIMIT = 512
_PROGRESS_DETAIL_FIELDS = {
    "discovered_files",
    "discovered_dirs",
    "analyzed_files",
    "total_files",
    "completed_frames",
    "total_frames",
    "unpacked_frames",
    "restored_files",
    "clean_dirs",
    "total_dirs",
}


def _publish_task_progress(
    task_id: str,
    phase: str,
    progress: float,
    details: Optional[Dict[str, Any]] = None,
    status: Optional[str] = None,
) -> None:
    """Записывает компактный безопасный снимок, допускающий вызов из worker-потоков."""
    phase = str(phase)[:40]
    fraction = min(1.0, max(0.0, float(progress)))
    clean_details = {
        key: int(value)
        for key, value in (details or {}).items()
        if key in _PROGRESS_DETAIL_FIELDS and isinstance(value, (int, float))
    }
    inferred_status = status or (
        "COMPLETED" if phase == "completed" else "ERROR" if phase == "error" else "RUNNING"
    )
    snapshot = {
        "task_id": task_id,
        "status": inferred_status,
        "phase": phase,
        "progress": fraction,
        "details": clean_details,
        "updated_at": time.time(),
    }
    with _task_progress_lock:
        task_progress[task_id] = snapshot
        while len(task_progress) > _TASK_PROGRESS_LIMIT:
            removable_id = next(
                (
                    old_id
                    for old_id, old in task_progress.items()
                    if old_id != task_id and old.get("status") in {"COMPLETED", "ERROR", "PAUSED"}
                ),
                None,
            )
            if removable_id is None:
                removable_id = next((old_id for old_id in task_progress if old_id != task_id), task_id)
            task_progress.pop(removable_id, None)


def _snapshot_task_progress() -> Dict[str, Dict[str, Any]]:
    with _task_progress_lock:
        return {
            task_id: {**progress, "details": dict(progress.get("details", {}))}
            for task_id, progress in task_progress.items()
        }


def _task_progress_callback(
    task_id: str, phase: str, fraction: float, details: Dict[str, Any]
) -> None:
    _publish_task_progress(task_id, phase, fraction, details)
    if phase == "error":
        storage.update_task(task_id, {"status": "ERROR"})


def _reserve_task_run(task_id: str) -> bool:
    with _active_task_runs_lock:
        if task_id in _active_task_runs:
            return False
        _active_task_runs.add(task_id)
        return True


def _release_task_run(task_id: str) -> None:
    with _active_task_runs_lock:
        _active_task_runs.discard(task_id)


def _is_task_run_active(task_id: str) -> bool:
    with _active_task_runs_lock:
        return task_id in _active_task_runs


def _canonical_archive_path(path: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def _ensure_unique_archive_path(path: str, exclude_task_id: Optional[str] = None) -> None:
    canonical = _canonical_archive_path(path)
    for existing in storage.list_tasks():
        if existing["id"] == exclude_task_id:
            continue
        if _canonical_archive_path(existing["output_archive_path"]) == canonical:
            raise HTTPException(
                status_code=409,
                detail="Этот путь архива уже назначен другой задаче",
            )


_bootstrap_lock = threading.Lock()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global demo_paths
    if not os.environ.get("SKIP_BOOTSTRAP"):
        demo_paths = await asyncio.to_thread(ensure_demo_workspace, WORKSPACE_DATA_DIR, storage)
        asyncio.create_task(asyncio.to_thread(_bootstrap_initial_demo_runs))
    yield
    for sess in list(live_sessions.values()):
        try:
            await asyncio.to_thread(sess.stop_background_worker, 1.0)
        except Exception:
            pass
    try:
        global_governor.close()
    except Exception:
        pass


app = FastAPI(
    title="RESERV — Intelligent Lossless Backup & Compression Engine",
    version="1.0.0",
    description="Панель управления задачами резервного копирования, 12 цепочками сжатия, деконструкцией Reflate и планировщиком Cold-First",
    lifespan=lifespan,
)


def _on_live_state_change(tid: str, snapshot: Dict[str, Any]) -> None:
    try:
        updates: Dict[str, Any] = {}
        if snapshot.get("last_backup_stats"):
            updates["last_stats"] = snapshot["last_backup_stats"]
        if updates:
            storage.update_task(tid, updates)
        storage.sync_live_directory_aging(
            tid,
            snapshot.get("cold_queue", []),
            generation=int(snapshot.get("batches_completed", 0)),
        )
    except Exception:
        pass


def _get_or_create_live_session(task_dict: Dict[str, Any]) -> LiveCompressionSession:
    tid = task_dict["id"]
    force_flag = bool(task_dict.get("force_compress", False))
    if tid not in live_sessions:
        pwd = storage.get_internal_password(tid)
        cipher_map = {
            "XCHACHA20_POLY1305": CIPHER_XCHACHA20_POLY1305,
            "AES256_GCM": CIPHER_AES256_GCM,
            "NONE": CIPHER_NONE,
        }
        sess = LiveCompressionSession(
            task_id=tid,
            source_paths=task_dict["source_paths"],
            output_archive_path=task_dict["output_archive_path"],
            password=pwd,
            aead_cipher=cipher_map.get(task_dict.get("aead_cipher", ""), CIPHER_XCHACHA20_POLY1305),
            solid_frame_size_mb=int(task_dict.get("solid_block_size_mb", 16)),
            governor=global_governor,
            force_bypass_governor=force_flag,
            on_state_change=lambda snap: _on_live_state_change(tid, snap),
            on_progress=lambda phase, fraction, details: _task_progress_callback(
                tid, phase, fraction, details
            ),
        )
        live_sessions[tid] = sess
    else:
        live_sessions[tid].force_bypass_governor = force_flag
    return live_sessions[tid]


# Инициализируем демо-задачи при старте, чтобы в UI сразу были готовый сжатый архив `.rsvx` и живая очередь из 20 папок
def _bootstrap_initial_demo_runs() -> None:
    global demo_paths
    if os.environ.get("SKIP_BOOTSTRAP"):
        return

    with _bootstrap_lock:
        demo_paths = ensure_demo_workspace(WORKSPACE_DATA_DIR, storage)
        tasks = storage.list_tasks()
        for t in tasks:
            # Пропускаем тяжелые операции при старте если архив уже есть
            if t["task_mode"] == "ONE_SHOT_MAX" and not t["archive_exists"]:
                try:
                    coord = OneShotBackupCoordinator(
                        solid_frame_size_mb=t.get("solid_block_size_mb", 16),
                        enable_reflate=True,
                        enable_dedup=True,
                    )
                    stats = coord.create_backup(
                        source_paths=t["source_paths"],
                        output_archive_path=t["output_archive_path"],
                        password=storage.get_internal_password(t["id"]),
                        fast_kdf=True,
                    )
                    storage.update_task(
                        t["id"],
                        {"status": "COMPLETED", "last_stats": stats.to_dict()},
                    )
                    dom_chain = (
                        max(stats.chain_distribution.items(), key=lambda kv: kv[1])[0]
                        if stats.chain_distribution
                        else "CHAIN_01"
                    )
                    storage.record_task_run(
                        task_id=t["id"],
                        uncompressed_bytes=stats.uncompressed_bytes,
                        compressed_bytes=stats.compressed_bytes,
                        compression_ratio=stats.compression_ratio,
                        files_processed=stats.total_files,
                        dominant_chain_id=dom_chain,
                        status="COMPLETED",
                        details=stats.to_dict(),
                    )
                except Exception:
                    pass
            elif t["task_mode"] == "LIVE_CONTINUOUS" and t["status"] == "IDLE":
                try:
                    storage.update_task(t["id"], {"status": "PAUSED"})
                except Exception:
                    pass


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================================
# Pydantic-схемы запросов
# ============================================================================
class CreateTaskRequest(BaseModel):
    name: str = Field(..., min_length=1)
    task_mode: str = Field("ONE_SHOT_MAX", pattern="^(ONE_SHOT_MAX|LIVE_CONTINUOUS)$")
    source_paths: List[str] = Field(..., min_length=1)
    output_archive_path: str = Field(..., min_length=1)
    password: Optional[str] = None
    aead_cipher: str = "XCHACHA20_POLY1305"
    solid_block_size_mb: int = 16
    cpu_limit_pct: float = 50.0
    idle_min_seconds: int = 900
    force_compress: bool = False


class UpdateTaskRequest(BaseModel):
    name: Optional[str] = None
    task_mode: Optional[str] = None
    source_paths: Optional[List[str]] = None
    output_archive_path: Optional[str] = None
    password: Optional[str] = None
    aead_cipher: Optional[str] = None
    solid_block_size_mb: Optional[int] = None
    cpu_limit_pct: Optional[float] = None
    idle_min_seconds: Optional[int] = None
    force_compress: Optional[bool] = None


class ForceCompressRequest(BaseModel):
    force_compress: bool


class ForceCompressByIdRequest(BaseModel):
    task_id: str = Field(..., min_length=1)
    force_compress: bool


class InspectArchiveRequest(BaseModel):
    archive_path: str
    password: Optional[str] = None


class RestoreArchiveRequest(BaseModel):
    archive_path: str
    destination_path: str
    password: Optional[str] = None
    selected_paths: Optional[List[str]] = None
    include_virtual_inner: bool = False


class GovernorSimulateRequest(BaseModel):
    cpu_pct: Optional[float] = None
    idle_sec: Optional[float] = None
    trigger_user_activity: bool = False
    reset_to_eligible: bool = False
    clear_simulation: bool = False


class ActivityReportRequest(BaseModel):
    source: str = Field("browser_ui", min_length=1, max_length=64)


class SimulateFsEventRequest(BaseModel):
    event_type: str = Field("modified", pattern="^(created|modified|deleted)$")
    dir_rel_path: str = ""
    file_name: Optional[str] = None
    content_text: Optional[str] = None


class AnalyzePreviewRequest(BaseModel):
    target_path: str


# ============================================================================
# Маршруты UI и справочников
# ============================================================================
@app.get("/", response_class=HTMLResponse)
async def serve_ui() -> Any:
    if os.path.isfile(UI_HTML_PATH):
        return FileResponse(
            UI_HTML_PATH,
            media_type="text/html",
            headers={"Cache-Control": "no-store"},
        )
    return HTMLResponse("<h1>RESERV Engine API is running</h1>")


def _collect_system_overview_sync() -> Dict[str, Any]:
    global demo_paths
    if not os.environ.get("SKIP_BOOTSTRAP"):
        demo_paths = ensure_demo_workspace(WORKSPACE_DATA_DIR, storage)
    tasks = storage.list_tasks()
    gov = global_governor.evaluate()
    return {
        "status": "ok",
        "api_features": ["force_compress_lever", "activity_probe_v2", "fast_refresh"],
        "workspace_paths": demo_paths,
        "governor": gov.to_dict(),
        "canonical_chains": CANONICAL_CHAINS,
        "tasks_count": len(tasks),
        "recent_runs": storage.list_task_runs(limit=15),
    }


@app.get("/api/v1/system/overview")
async def get_system_overview() -> Dict[str, Any]:
    return await asyncio.to_thread(_collect_system_overview_sync)


def _list_tasks_sync(include_live_status: bool = False) -> List[Dict[str, Any]]:
    global demo_paths
    if not demo_paths and not os.environ.get("SKIP_BOOTSTRAP"):
        demo_paths = ensure_demo_workspace(WORKSPACE_DATA_DIR, storage)
    tasks = storage.list_tasks()
    if include_live_status:
        for t in tasks:
            if t["task_mode"] == "LIVE_CONTINUOUS":
                sess = _get_or_create_live_session(t)
                t["live_status"] = sess.get_status()
    else:
        gov_dict: Optional[Dict[str, Any]] = None
        for t in tasks:
            if t["task_mode"] == "LIVE_CONTINUOUS":
                sess = live_sessions.get(t["id"])
                if sess is not None:
                    if gov_dict is None:
                        gov_dict = global_governor.evaluate().to_dict()
                    t["live_status"] = sess.get_summary(governor_dict=gov_dict)
    return tasks


# ============================================================================
# 1. Управление задачами (CRUD + Запуск / Пауза)
# ============================================================================
@app.get("/api/v1/tasks")
async def list_tasks(include_live_status: bool = Query(False)) -> Dict[str, Any]:
    tasks = await asyncio.to_thread(_list_tasks_sync, include_live_status)
    return {"tasks": tasks}


def _apply_force_compress_sync(task_id: str, enabled: bool) -> Dict[str, Any]:
    existing = storage.get_task(task_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    updated = storage.update_task(task_id, {"force_compress": bool(enabled)})
    assert updated is not None
    if updated["task_mode"] == "LIVE_CONTINUOUS":
        sess = _get_or_create_live_session(updated)
        sess.set_force_bypass_governor(bool(enabled))
        with sess.queue._lock:
            total_d = len(sess.queue.nodes_by_id)
            dirty_d = sum(1 for n in sess.queue.nodes_by_id.values() if n.dirty_count > 0)
            clean_d = max(0, total_d - dirty_d)
            has_pending = dirty_d > 0 or sess.queue.pending_tombstone_sync
        if enabled:
            if updated["status"] != "ACTIVE_MONITORING":
                updated = storage.update_task(task_id, {"status": "ACTIVE_MONITORING"}) or updated
            if has_pending:
                _publish_task_progress(
                    task_id,
                    "compressing",
                    (clean_d / total_d) if total_d > 0 else 0.0,
                    {"clean_dirs": clean_d, "total_dirs": total_d},
                    status="RUNNING",
                )
            else:
                _publish_task_progress(
                    task_id,
                    "completed",
                    1.0,
                    {"clean_dirs": total_d, "total_dirs": total_d},
                    status="COMPLETED",
                )
            sess.start_background_worker(poll_interval_sec=1.5)
        else:
            if updated["status"] == "ACTIVE_MONITORING" and has_pending and not global_governor.evaluate().can_compress:
                _publish_task_progress(
                    task_id,
                    "waiting",
                    (clean_d / total_d) if total_d > 0 else 0.0,
                    {"clean_dirs": clean_d, "total_dirs": total_d},
                    status="WAITING",
                )
        updated["live_status"] = sess.get_summary()
    return updated


@app.post("/api/v1/tasks")
async def create_task(req: CreateTaskRequest) -> Dict[str, Any]:
    _ensure_unique_archive_path(req.output_archive_path)
    for sp in req.source_paths:
        if not os.path.exists(os.path.abspath(sp)):
            raise HTTPException(status_code=400, detail=f"Исходный путь не существует: {sp}")
    task = storage.create_task(
        name=req.name,
        task_mode=req.task_mode,
        source_paths=req.source_paths,
        output_archive_path=req.output_archive_path,
        password=req.password if req.password else None,
        aead_cipher=req.aead_cipher,
        solid_block_size_mb=req.solid_block_size_mb,
        cpu_limit_pct=req.cpu_limit_pct,
        idle_min_seconds=req.idle_min_seconds,
        force_compress=req.force_compress,
    )
    if task["task_mode"] == "LIVE_CONTINUOUS":
        if task["force_compress"]:
            task = await asyncio.to_thread(_apply_force_compress_sync, task["id"], True)
        else:
            sess = await asyncio.to_thread(_get_or_create_live_session, task)
            task["live_status"] = sess.get_status()
    return {"task": task}


@app.patch("/api/v1/tasks/{task_id}")
async def update_task(task_id: str, req: UpdateTaskRequest) -> Dict[str, Any]:
    updates = {k: v for k, v in req.model_dump().items() if v is not None}
    if set(updates.keys()) == {"force_compress"}:
        updated = await asyncio.to_thread(_apply_force_compress_sync, task_id, bool(updates["force_compress"]))
        return {"task": updated}
    if _is_task_run_active(task_id):
        raise HTTPException(status_code=409, detail="Нельзя изменить задачу во время текущего шага")
    if "output_archive_path" in updates:
        _ensure_unique_archive_path(updates["output_archive_path"], exclude_task_id=task_id)
    if "source_paths" in updates:
        for sp in updates["source_paths"]:
            if not os.path.exists(os.path.abspath(sp)):
                raise HTTPException(status_code=400, detail=f"Исходный путь не существует: {sp}")
    force_val = updates.pop("force_compress", None)
    updated = storage.update_task(task_id, updates)
    if not updated:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    if task_id in live_sessions:
        await asyncio.to_thread(live_sessions[task_id].stop_background_worker, None)
        live_sessions.pop(task_id, None)
    if force_val is not None:
        updated = await asyncio.to_thread(_apply_force_compress_sync, task_id, bool(force_val))
    elif updated["task_mode"] == "LIVE_CONTINUOUS":
        updated["live_status"] = _get_or_create_live_session(updated).get_status()
    return {"task": updated}


@app.post("/api/v1/tasks/force-compress")
async def set_task_force_compress_by_body(req: ForceCompressByIdRequest) -> Dict[str, Any]:
    updated = await asyncio.to_thread(_apply_force_compress_sync, req.task_id, req.force_compress)
    return {"task": updated}


@app.post("/api/v1/tasks/{task_id}/force-compress")
@app.put("/api/v1/tasks/{task_id}/force-compress")
async def set_task_force_compress(task_id: str, req: ForceCompressRequest) -> Dict[str, Any]:
    updated = await asyncio.to_thread(_apply_force_compress_sync, task_id, req.force_compress)
    return {"task": updated}


@app.delete("/api/v1/tasks/{task_id}")
async def delete_task(
    task_id: str,
    delete_archive_file: bool = Query(False),
) -> Dict[str, Any]:
    if _is_task_run_active(task_id):
        raise HTTPException(status_code=409, detail="Нельзя удалить задачу во время текущего шага")
    if task_id in live_sessions:
        await asyncio.to_thread(live_sessions[task_id].stop_background_worker, None)
        live_sessions.pop(task_id, None)
    ok = storage.delete_task(task_id, delete_archive_file=delete_archive_file)
    if not ok:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    with _task_progress_lock:
        task_progress.pop(task_id, None)
    return {"deleted": True, "task_id": task_id}


@app.post("/api/v1/tasks/{task_id}/start")
async def start_task(task_id: str) -> Dict[str, Any]:
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    _ensure_unique_archive_path(task["output_archive_path"], exclude_task_id=task_id)

    if not _reserve_task_run(task_id):
        raise HTTPException(status_code=409, detail="Задача уже выполняется")
    try:
        pwd = storage.get_internal_password(task_id)
        cipher_map = {
            "XCHACHA20_POLY1305": CIPHER_XCHACHA20_POLY1305,
            "AES256_GCM": CIPHER_AES256_GCM,
            "NONE": CIPHER_NONE,
        }
        cipher_id = cipher_map.get(task.get("aead_cipher", ""), CIPHER_XCHACHA20_POLY1305)

        if task["task_mode"] == "ONE_SHOT_MAX":
            storage.update_task(task_id, {"status": "RUNNING"})
            _publish_task_progress(task_id, "starting", 0.0)
            try:
                coord = OneShotBackupCoordinator(
                    solid_frame_size_mb=task.get("solid_block_size_mb", 16),
                    enable_reflate=True,
                    enable_dedup=True,
                )
                stats = await asyncio.to_thread(
                    coord.create_backup,
                    source_paths=task["source_paths"],
                    output_archive_path=task["output_archive_path"],
                    password=pwd,
                    aead_cipher=cipher_id if pwd else CIPHER_NONE,
                    fast_kdf=True,
                    progress_cb=lambda phase, fraction, details: _task_progress_callback(
                        task_id, phase, fraction, details
                    ),
                )
                _publish_task_progress(task_id, "completed", 1.0, status="COMPLETED")
                updated = storage.update_task(
                    task_id,
                    {"status": "COMPLETED", "last_stats": stats.to_dict()},
                )
                dom_chain = (
                    max(stats.chain_distribution.items(), key=lambda kv: kv[1])[0]
                    if stats.chain_distribution
                    else "CHAIN_01"
                )
                storage.record_task_run(
                    task_id=task_id,
                    uncompressed_bytes=stats.uncompressed_bytes,
                    compressed_bytes=stats.compressed_bytes,
                    compression_ratio=stats.compression_ratio,
                    files_processed=stats.total_files,
                    dominant_chain_id=dom_chain,
                    status="COMPLETED",
                    details=stats.to_dict(),
                )
                return {"task": updated, "backup_stats": stats.to_dict()}
            except Exception as e:
                _publish_task_progress(task_id, "error", 0.0, status="ERROR")
                storage.update_task(task_id, {"status": "ERROR"})
                raise HTTPException(status_code=500, detail=str(e))
        else:
            force_flag = bool(task.get("force_compress", False))
            sess = await asyncio.to_thread(_get_or_create_live_session, task)
            sess.set_force_bypass_governor(force_flag)
            _publish_task_progress(
                task_id,
                "compressing" if force_flag else "waiting",
                0.0,
                status="RUNNING" if force_flag else "WAITING",
            )
            sess.start_background_worker(poll_interval_sec=1.5)
            step_res = await asyncio.to_thread(
                sess.step_compress_coldest_folder, force_bypass_governor=force_flag
            )
            if sess.last_backup_stats:
                storage.update_task(
                    task_id,
                    {"status": "ACTIVE_MONITORING", "last_stats": sess.last_backup_stats.to_dict()},
                )
            else:
                storage.update_task(task_id, {"status": "ACTIVE_MONITORING"})
            updated = storage.get_task(task_id)
            if updated:
                updated["live_status"] = sess.get_status()
            return {"task": updated, "step_result": step_res}

    finally:
        _release_task_run(task_id)

@app.post("/api/v1/tasks/{task_id}/pause")
async def pause_task(task_id: str) -> Dict[str, Any]:
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    if _is_task_run_active(task_id):
        raise HTTPException(status_code=409, detail="Задача ещё выполняет текущий шаг")
    if task_id in live_sessions:
        await asyncio.to_thread(live_sessions[task_id].stop_background_worker, None)
    updated = storage.update_task(task_id, {"status": "PAUSED"})
    if updated and updated["task_mode"] == "LIVE_CONTINUOUS":
        current = _snapshot_task_progress().get(task_id)
        if current and current.get("status") in {"RUNNING", "WAITING"}:
            _publish_task_progress(
                task_id,
                current.get("phase", "paused"),
                current.get("progress", 0.0),
                current.get("details", {}),
                status="PAUSED",
            )
        updated["live_status"] = _get_or_create_live_session(updated).get_status()
    return {"task": updated}


@app.post("/api/v1/tasks/{task_id}/resume")
async def resume_task(task_id: str) -> Dict[str, Any]:
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    status_target = "ACTIVE_MONITORING" if task["task_mode"] == "LIVE_CONTINUOUS" else "IDLE"
    updated = storage.update_task(task_id, {"status": status_target})
    if updated and updated["task_mode"] == "LIVE_CONTINUOUS":
        force_flag = bool(updated.get("force_compress", False))
        sess = await asyncio.to_thread(_get_or_create_live_session, updated)
        sess.set_force_bypass_governor(force_flag)
        _publish_task_progress(
            task_id,
            "compressing" if force_flag else "waiting",
            0.0,
            status="RUNNING" if force_flag else "WAITING",
        )
        sess.start_background_worker(poll_interval_sec=1.5)
        updated["live_status"] = sess.get_status()
    return {"task": updated}


@app.get("/api/v1/tasks/{task_id}/runs")
async def get_task_runs(task_id: str, limit: int = Query(25, ge=1, le=200)) -> Dict[str, Any]:
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    return {"task_id": task_id, "runs": storage.list_task_runs(task_id=task_id, limit=limit)}


# ============================================================================
# 2. Живое сжатие (Вариант 2): Очередь Cold-First, пошаговое сжатие и мутации ФС
# ============================================================================
@app.get("/api/v1/tasks/{task_id}/cold-queue")
async def get_task_cold_queue(task_id: str, rescan: bool = Query(True)) -> Dict[str, Any]:
    task = await asyncio.to_thread(storage.get_task, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    already_exists = task_id in live_sessions
    sess = await asyncio.to_thread(_get_or_create_live_session, task)
    if rescan and already_exists:
        await asyncio.to_thread(sess.rescan_filesystem)
    return await asyncio.to_thread(sess.get_status)


@app.post("/api/v1/tasks/{task_id}/step-coldest")
async def step_compress_coldest(
    task_id: str,
    force_bypass_governor: bool = Query(False),
) -> Dict[str, Any]:
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    if not _reserve_task_run(task_id):
        raise HTTPException(status_code=409, detail="Задача уже выполняется")
    try:
        effective_force = bool(force_bypass_governor or task.get("force_compress", False))
        sess = await asyncio.to_thread(_get_or_create_live_session, task)
        _publish_task_progress(
            task_id,
            "compressing" if effective_force else "waiting",
            0.0,
            status="RUNNING" if effective_force else "WAITING",
        )
        res = await asyncio.to_thread(
            sess.step_compress_coldest_folder,
            force_bypass_governor=effective_force,
        )
        if sess.last_backup_stats:
            storage.update_task(
                task_id,
                {"status": "ACTIVE_MONITORING", "last_stats": sess.last_backup_stats.to_dict()},
            )
            if res.get("executed"):
                cold_q = res.get("cold_queue") or []
                if all(int(d.get("dirty_count", 0)) == 0 for d in cold_q):
                    _publish_task_progress(task_id, "completed", 1.0, status="COMPLETED")
        return res
    finally:
        _release_task_run(task_id)


@app.post("/api/v1/tasks/{task_id}/simulate-fs-event")
async def simulate_filesystem_mutation(
    task_id: str,
    req: SimulateFsEventRequest,
) -> Dict[str, Any]:
    """
    Позволяет прямо из веб-панели добавить, модифицировать или удалить файл в любой папке
    иерархии живого сжатия и наглядно увидеть, как метка `T_own(d*)` обновляется на текущее время,
    а папка `d*` мгновенно перемещается из головы очереди в самый конец («теплый хвост»).
    """
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    sess = _get_or_create_live_session(task)
    root_dir = os.path.realpath(os.path.abspath(task["source_paths"][0]))
    norm_rel_dir = req.dir_rel_path.replace("\\", "/").strip("/")
    if norm_rel_dir and any(seg in ("..", ".") for seg in norm_rel_dir.split("/")):
        raise HTTPException(status_code=400, detail="Недопустимый относительный путь директории (Path Traversal Guard)")
    target_dir = os.path.realpath(os.path.join(root_dir, norm_rel_dir)) if norm_rel_dir else root_dir
    if os.path.commonpath([root_dir, target_dir]) != root_dir:
        raise HTTPException(status_code=400, detail="Выход за пределы корневой директории задачи запрещен")
    os.makedirs(target_dir, exist_ok=True)

    raw_fname = req.file_name or f"live_change_{int(time.time())}.txt"
    fname = os.path.basename(raw_fname.replace("\\", "/"))
    if not fname or fname in (".", ".."):
        raise HTTPException(status_code=400, detail="Некорректное имя файла")
    abs_file = os.path.realpath(os.path.join(target_dir, fname))
    if os.path.commonpath([root_dir, abs_file]) != root_dir:
        raise HTTPException(status_code=400, detail="Выход файла за пределы корневой директории задачи запрещен")
    rel_file = f"{norm_rel_dir}/{fname}".strip("/") if norm_rel_dir else fname

    now_ns = int(time.time() * 1e9)
    if req.event_type == "deleted":
        # Если указанный файл не существует, удалим первый найденный файл в выбранной папке
        if not os.path.isfile(abs_file):
            existing_files = [
                f for f in os.listdir(target_dir) if os.path.isfile(os.path.join(target_dir, f))
            ]
            if existing_files:
                fname = existing_files[0]
                abs_file = os.path.join(target_dir, fname)
                rel_file = f"{norm_rel_dir}/{fname}".strip("/") if norm_rel_dir else fname
        if os.path.isfile(abs_file):
            os.remove(abs_file)
        shift_ev = sess.queue.on_filesystem_event(
            event_type="deleted",
            abs_file_path=abs_file,
            rel_dir=norm_rel_dir,
            rel_file_path=rel_file,
            mtime_ns=now_ns,
        )
    else:
        text = req.content_text or (
            f"Живое изменение ({req.event_type}) в папке {norm_rel_dir or '/'} "
            f"в {time.strftime('%Y-%m-%d %H:%M:%S')}.\n" * 15
        )
        with open(abs_file, "w", encoding="utf-8") as wf:
            wf.write(text)
        os.utime(abs_file, ns=(now_ns, now_ns))
        shift_ev = sess.queue.on_filesystem_event(
            event_type=req.event_type,
            abs_file_path=abs_file,
            rel_dir=norm_rel_dir,
            rel_file_path=rel_file,
            mtime_ns=now_ns,
            size=len(text.encode("utf-8")),
        )

    return {
        "mutation_applied": True,
        "shift_event": shift_ev,
        "live_status": sess.get_status(),
    }


# ============================================================================
# 3. Регулятор ресурсов ЦП и простоя (Resource & Idle Governor)
# ============================================================================
@app.get("/api/v1/telemetry/governor")
async def get_governor_telemetry() -> Dict[str, Any]:
    tel = await asyncio.to_thread(global_governor.evaluate)
    return tel.to_dict()


@app.post("/api/v1/telemetry/activity")
async def report_user_activity(req: ActivityReportRequest) -> Dict[str, Any]:
    tel = await asyncio.to_thread(global_governor.notify_user_activity, source=req.source)
    return tel.to_dict()


@app.post("/api/v1/telemetry/governor/simulate")
async def simulate_governor_state(req: GovernorSimulateRequest) -> Dict[str, Any]:
    if req.clear_simulation:
        tel = await asyncio.to_thread(global_governor.set_simulation_metrics, cpu_pct=None, idle_sec=None)
        return tel.to_dict()
    if req.trigger_user_activity:
        tel = await asyncio.to_thread(global_governor.notify_user_activity, source="manual_test")
        return tel.to_dict()
    if req.reset_to_eligible:
        tel = await asyncio.to_thread(global_governor.set_simulation_metrics, cpu_pct=18.5, idle_sec=960.0)
        return tel.to_dict()
    tel = await asyncio.to_thread(global_governor.set_simulation_metrics, cpu_pct=req.cpu_pct, idle_sec=req.idle_sec)
    return tel.to_dict()


# ============================================================================
# 4. Инспекция архивов `.rsvx`, криптографическая верификация и распаковка
# ============================================================================
@app.post("/api/v1/archives/inspect")
async def inspect_archive(req: InspectArchiveRequest) -> Dict[str, Any]:
    rc = RestoreCoordinator()
    try:
        sb, tail, catalog, _ = await asyncio.to_thread(
            rc.inspect_archive, req.archive_path, password=req.password
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    cipher_names = {
        CIPHER_NONE: "NONE",
        CIPHER_XCHACHA20_POLY1305: "XCHACHA20_POLY1305",
        CIPHER_AES256_GCM: "AES256_GCM",
    }
    return {
        "archive_path": os.path.abspath(req.archive_path),
        "archive_size_bytes": os.path.getsize(os.path.abspath(req.archive_path)),
        "superblock": {
            "version": f"{sb.version_major}.{sb.version_minor}",
            "archive_uuid_hex": sb.archive_uuid.hex(),
            "created_utc_ns": sb.created_utc_ns,
            "encrypted": sb.aead_cipher != CIPHER_NONE,
            "aead_cipher": cipher_names.get(sb.aead_cipher, str(sb.aead_cipher)),
            "argon2_mem_mib": sb.argon2_mem_mib,
            "argon2_iters": sb.argon2_iters,
            "catalog_offset": sb.catalog_offset,
            "catalog_size": sb.catalog_size,
            "header_crc64_hex": f"{sb.header_crc64:016x}",
        },
        "tail_superblock": {
            "generation_id": tail.generation_id,
            "total_frames": tail.total_frames,
            "total_uncompressed_bytes": tail.total_uncompressed_bytes,
            "total_compressed_bytes": tail.total_compressed_bytes,
            "merkle_root_blake3_hex": tail.merkle_root_blake3.hex(),
            "tail_crc64_hex": f"{tail.tail_crc64:016x}",
        },
        "chain_recipes": [cr.to_dict() for cr in catalog.chain_recipes],
        "reflate_recipes_count": len(catalog.reflate_recipes),
        "frames": [fl.to_dict() for fl in catalog.frames],
        "files": [fe.to_dict() for fe in catalog.files],
    }


@app.post("/api/v1/archives/restore")
async def restore_archive(req: RestoreArchiveRequest) -> Dict[str, Any]:
    rc = RestoreCoordinator()
    try:
        stats = await asyncio.to_thread(
            rc.restore,
            archive_path=req.archive_path,
            destination_path=req.destination_path,
            password=req.password,
            selected_paths=req.selected_paths,
            include_virtual_inner=req.include_virtual_inner,
        )
        return {"status": "ok", "restore_stats": stats.to_dict()}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/archives/verify")
async def verify_archive(req: InspectArchiveRequest) -> Dict[str, Any]:
    rc = RestoreCoordinator()
    try:
        sb, tail, catalog = await asyncio.to_thread(
            rc.verify_archive, req.archive_path, password=req.password
        )
        return {
            "verified": True,
            "archive_uuid_hex": sb.archive_uuid.hex(),
            "merkle_root_blake3_hex": tail.merkle_root_blake3.hex(),
            "total_frames": tail.total_frames,
            "total_entries": len(catalog.files),
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# ============================================================================
# 5. Интерактивная диагностика 24-признакового ML-маршрутизатора цепочек
# ============================================================================
def _run_analyze_preview(abs_p: str) -> Dict[str, Any]:
    analyzer = IntelligentContentAnalyzer(enable_micro_trial=True)
    clusterer = SimilaritySolidClusterer(target_frame_bytes=16 * 1024 * 1024)
    analyzed_files = []
    truncated = False
    max_files = 120

    if os.path.isfile(abs_p):
        with open(abs_p, "rb") as f:
            data = f.read()
        analyzed_files.append(analyzer.analyze_bytes(data, file_path=abs_p, rel_path=os.path.basename(abs_p)))
    else:
        for root, dirs, files in os.walk(abs_p):
            dirs.sort()
            files.sort()
            for fn in files:
                fp = os.path.join(root, fn)
                if os.path.islink(fp) or not os.path.isfile(fp):
                    continue
                if len(analyzed_files) >= max_files:
                    truncated = True
                    break
                rel = os.path.relpath(fp, abs_p).replace("\\", "/")
                with open(fp, "rb") as f:
                    data = f.read()
                analyzed_files.append(analyzer.analyze_bytes(data, file_path=fp, rel_path=rel))
            if truncated:
                break

    clusters = clusterer.build_clusters(analyzed_files)
    chain_summary: Dict[str, Dict[str, int]] = {}
    for fa in analyzed_files:
        cs = chain_summary.setdefault(fa.selected_chain, {"files": 0, "bytes": 0})
        cs["files"] += 1
        cs["bytes"] += fa.size

    return {
        "target_path": abs_p,
        "total_analyzed_files": len(analyzed_files),
        "truncated": truncated,
        "chain_summary": chain_summary,
        "files": [fa.to_dict() for fa in analyzed_files],
        "solid_clusters": [
            {
                "cluster_id": c.cluster_id,
                "chain_id": c.chain_id,
                "chain_code_name": c.chain_code_name,
                "total_bytes": c.total_bytes,
                "files_count": len(c.files),
                "file_paths": [f.rel_path for f in c.files],
            }
            for c in clusters
        ],
    }


@app.post("/api/v1/analyze/preview")
async def analyze_path_preview(req: AnalyzePreviewRequest) -> Dict[str, Any]:
    abs_p = os.path.abspath(req.target_path)
    if not os.path.exists(abs_p):
        raise HTTPException(status_code=404, detail=f"Путь не найден: {req.target_path}")
    return await asyncio.to_thread(_run_analyze_preview, abs_p)


# ============================================================================
# 6. WebSocket поток телеметрии реального времени (/api/v1/ws/events)
# ============================================================================
@app.websocket("/api/v1/ws/events")
async def websocket_telemetry(ws: WebSocket) -> None:
    await ws.accept()
    ws_clients.append(ws)
    try:
        while True:
            gov = await asyncio.to_thread(lambda: global_governor.evaluate().to_dict())
            live_summaries = {
                tid: sess.get_summary(governor_dict=gov)
                for tid, sess in list(live_sessions.items())
            }
            await ws.send_json(
                {
                    "type": "telemetry_tick",
                    "timestamp": time.time(),
                    "governor": gov,
                    "live_sessions": live_summaries,
                    "task_progress": _snapshot_task_progress(),
                }
            )
            try:
                msg = await asyncio.wait_for(ws.receive_json(), timeout=1.0)
                if isinstance(msg, dict) and msg.get("type") == "user_activity":
                    src = str(msg.get("source") or "browser_ui").strip()[:64] or "browser_ui"
                    await asyncio.to_thread(global_governor.notify_user_activity, source=src)
            except asyncio.TimeoutError:
                pass
    except WebSocketDisconnect:
        pass
    finally:
        if ws in ws_clients:
            ws_clients.remove(ws)
