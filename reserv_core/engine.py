"""
Координатор однократного максимального сжатия (Вариант задачи 1) и движок побитового
восстановления (Задача распаковки) — `reserv-engine` (Этап 5 плана).
"""

from __future__ import annotations

import contextlib
import os
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import blake3

from reserv_core.analyzer import (
    FileAnalysisResult,
    IntelligentContentAnalyzer,
    SimilaritySolidClusterer,
)
from reserv_core.codecs import (
    CANONICAL_CHAINS,
    execute_pipeline_forward,
    execute_pipeline_inverse,
    train_zstd_dictionary,
)
from reserv_core.crypto import (
    KeyHierarchy,
    create_key_hierarchy,
    decrypt_frame_payload,
    encrypt_frame_payload,
    unlock_key_hierarchy,
)
from reserv_core.format_spec import (
    CIPHER_AES256_GCM,
    CIPHER_NONE,
    CIPHER_XCHACHA20_POLY1305,
    FLAG_ENCRYPTED,
    FLAG_HAS_REFLATE_DIRS,
    FLAG_SOLID_MODE,
    SOLID_FRAME_HEADER_SIZE,
    SUPERBLOCK_SIZE,
    TAIL_SUPERBLOCK_SIZE,
    ChainRecipeEntry,
    ChunkRef,
    FileEntry,
    FrameLocator,
    MasterCatalog,
    ReflateRecipeEntry,
    SolidFrameHeader,
    SuperblockHeader,
    TailSuperblock,
    compute_merkle_root,
)
from reserv_core.native_bridge import fastcdc_chunk
from reserv_core.reflate import deconstruct_container, reconstruct_container


@dataclass
class BackupStats:
    archive_path: str
    archive_uuid_hex: str
    total_files: int = 0
    total_dirs: int = 0
    nested_containers_deconstructed: int = 0
    virtual_inner_files_indexed: int = 0
    deduplicated_chunks: int = 0
    deduplicated_bytes: int = 0
    uncompressed_bytes: int = 0
    compressed_bytes: int = 0
    archive_file_bytes: int = 0
    compression_ratio: float = 1.0
    space_savings_pct: float = 0.0
    elapsed_sec: float = 0.0
    chain_distribution: Dict[str, int] = field(default_factory=dict)
    chain_bytes_distribution: Dict[str, int] = field(default_factory=dict)
    merkle_root_hex: str = ""
    encrypted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "archive_uuid_hex": self.archive_uuid_hex,
            "total_files": self.total_files,
            "total_dirs": self.total_dirs,
            "nested_containers_deconstructed": self.nested_containers_deconstructed,
            "virtual_inner_files_indexed": self.virtual_inner_files_indexed,
            "deduplicated_chunks": self.deduplicated_chunks,
            "deduplicated_bytes": self.deduplicated_bytes,
            "uncompressed_bytes": self.uncompressed_bytes,
            "compressed_bytes": self.compressed_bytes,
            "archive_file_bytes": self.archive_file_bytes,
            "compression_ratio": round(self.compression_ratio, 4),
            "space_savings_pct": round(self.space_savings_pct, 2),
            "elapsed_sec": round(self.elapsed_sec, 4),
            "chain_distribution": self.chain_distribution,
            "chain_bytes_distribution": self.chain_bytes_distribution,
            "merkle_root_hex": self.merkle_root_hex,
            "encrypted": self.encrypted,
        }


@dataclass
class RestoreStats:
    archive_path: str
    destination_path: str
    restored_files: int = 0
    restored_dirs: int = 0
    restored_bytes: int = 0
    verified_blake3_files: int = 0
    reconstructed_nested_containers: int = 0
    elapsed_sec: float = 0.0
    restored_paths: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "destination_path": self.destination_path,
            "restored_files": self.restored_files,
            "restored_dirs": self.restored_dirs,
            "restored_bytes": self.restored_bytes,
            "verified_blake3_files": self.verified_blake3_files,
            "reconstructed_nested_containers": self.reconstructed_nested_containers,
            "elapsed_sec": round(self.elapsed_sec, 4),
            "restored_paths": self.restored_paths,
        }


def sanitize_relative_path(rel_path: str, destination_root: str, is_virtual: bool = False) -> str:
    """
    Защита от Path Traversal (`Zip-Slip Guard` — раздел 2.5 `03_STATIC_BACKUP_AND_RESTORE_ENGINE.md`):
    - нормализует разделители `/` и `\\`;
    - отклоняет пути с `..`, ведущими `/` или Windows-дисками (`C:`);
    - проверяет, что канонический целевой путь строго находится внутри `destination_root`.
    """
    cleaned = rel_path.replace("\\", "/").strip("/")
    # Если это виртуальный путь вида archive.zip!/inner/doc.xml и его извлекают напрямую,
    # заменяем `!/` на `_contents/` (например, archive.zip_contents/inner/doc.xml),
    # чтобы исключить конфликт файла и папки (FileExistsError), когда одновременно распаковывается
    # и сам внешний файл archive.zip, и его внутренние элементы!
    if is_virtual and "!/" in cleaned:
        cleaned = cleaned.replace("!/", "_contents/")

    parts = [p for p in cleaned.split("/") if p and p != "."]
    if (
        not parts
        or any(p == ".." for p in parts)
        or (len(parts[0]) >= 2 and parts[0][1] == ":" and parts[0][0].isalpha())
    ):
        raise ValueError(f"Zip-Slip Guard: обнаружен небезопасный путь в архиве: {rel_path!r}")

    abs_dest_root = os.path.realpath(os.path.abspath(destination_root))
    candidate = os.path.abspath(os.path.join(abs_dest_root, *parts))
    # Проверяем как родительский каталог, так и сам целевой путь на случай симлинков, выходящих за пределы destination_root
    real_cand_parent = os.path.realpath(os.path.dirname(candidate))
    real_cand = os.path.realpath(candidate)
    if not (real_cand_parent == abs_dest_root or real_cand_parent.startswith(abs_dest_root + os.sep)):
        raise ValueError(f"Zip-Slip Guard: попытка выхода за пределы целевой папки: {rel_path!r}")
    if not (real_cand == abs_dest_root or real_cand.startswith(abs_dest_root + os.sep)):
        raise ValueError(f"Zip-Slip Guard: целевой симлинк выходит за пределы папки назначения: {rel_path!r}")

    return candidate


def _read_file_with_toctou_guard(path: str, max_retries: int = 3) -> Tuple[bytes, os.stat_result]:
    """
    Защита от гонок чтения (`TOCTOU Guard` — раздел 1.1 `03_STATIC_BACKUP_AND_RESTORE_ENGINE.md`):
    проверяет совпадение `(st_size, st_mtime_ns)` до и после чтения файла.
    """
    last_exc: Optional[Exception] = None
    for _ in range(max_retries):
        try:
            st_before = os.stat(path)
            with open(path, "rb") as f:
                data = f.read()
            st_after = os.stat(path)
            if (
                st_before.st_size == st_after.st_size
                and st_before.st_mtime_ns == st_after.st_mtime_ns
                and len(data) == st_after.st_size
            ):
                return data, st_after
        except Exception as e:
            last_exc = e
        time.sleep(0.01)
    if last_exc:
        raise last_exc
    # В крайнем случае возвращаем консистентный прочитанный срез и его актуальный stat
    st_final = os.stat(path)
    with open(path, "rb") as f:
        data = f.read()
    return data, st_final


class OneShotBackupCoordinator:
    """
    Координатор однократного максимального сжатия (Вариант задачи 1).
    Поддерживает как одиночные файлы, так и произвольные иерархии папок.
    """

    def __init__(
        self,
        solid_frame_size_mb: int = 16,
        enable_reflate: bool = True,
        enable_dedup: bool = True,
    ) -> None:
        self.analyzer = IntelligentContentAnalyzer(enable_micro_trial=True)
        self.clusterer = SimilaritySolidClusterer(
            target_frame_bytes=max(1, solid_frame_size_mb) * 1024 * 1024
        )
        self.enable_reflate = enable_reflate
        self.enable_dedup = enable_dedup

    def create_backup(
        self,
        source_paths: List[str],
        output_archive_path: str,
        password: Optional[str] = None,
        aead_cipher: int = CIPHER_XCHACHA20_POLY1305,
        fast_kdf: bool = False,
        progress_cb: Optional[Callable[[str, float, Dict[str, Any]], None]] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
        included_abs_files: Optional[Set[str]] = None,
    ) -> BackupStats:
        t0 = time.perf_counter()
        abs_output = os.path.realpath(os.path.abspath(output_archive_path))
        abs_output_part = abs_output + ".part"
        os.makedirs(os.path.dirname(abs_output), exist_ok=True)
        normalized_included: Optional[Set[str]] = (
            {os.path.realpath(os.path.abspath(p)) for p in included_abs_files}
            if included_abs_files is not None
            else None
        )

        archive_uuid = uuid.uuid4().bytes
        keys: KeyHierarchy = create_key_hierarchy(
            password=password,
            cipher_id=aead_cipher if password else CIPHER_NONE,
            fast_kdf=fast_kdf,
        )

        # ------------------------------------------------------------------
        # Фаза 1: Обход дерева исходных путей с Cycle Guard и Self-Inclusion Guard
        # ------------------------------------------------------------------
        visited_inodes: Set[Tuple[int, int]] = set()
        discovered_dirs: List[Tuple[str, str, os.stat_result]] = []
        seen_rel_dirs: Set[str] = set()
        discovered_files: List[Tuple[str, str]] = []
        used_rel_files: Set[str] = set()
        used_base_prefixes: Set[str] = set()

        single_root = len(source_paths) == 1
        for src_idx, src in enumerate(source_paths):
            abs_src = os.path.abspath(src)
            real_src = os.path.realpath(abs_src)
            if not os.path.exists(real_src):
                raise FileNotFoundError(f"Исходный путь не найден: {src}")

            # Self-Inclusion Guard: исключаем сам выходной .rsvx и его .part файл
            if real_src in (abs_output, abs_output_part):
                continue

            if os.path.isfile(real_src):
                if normalized_included is not None and real_src not in normalized_included:
                    continue
                base_fn = os.path.basename(abs_src)
                rel_name = base_fn
                if rel_name in used_rel_files:
                    parent_tag = os.path.basename(os.path.dirname(abs_src)) or f"src_{src_idx}"
                    rel_name = f"{parent_tag}/{base_fn}"
                    dup_idx = 2
                    while rel_name in used_rel_files:
                        rel_name = f"{parent_tag}_{dup_idx}/{base_fn}"
                        dup_idx += 1
                used_rel_files.add(rel_name)
                discovered_files.append((real_src, rel_name))
            elif os.path.isdir(real_src):
                base_prefix = "" if single_root else os.path.basename(abs_src.rstrip("/\\"))
                if base_prefix and base_prefix in used_base_prefixes:
                    raw_prefix = base_prefix
                    dup_dir_idx = 2
                    while base_prefix in used_base_prefixes:
                        base_prefix = f"{raw_prefix}_{dup_dir_idx}"
                        dup_dir_idx += 1
                if base_prefix:
                    used_base_prefixes.add(base_prefix)
                for root, dirs, files in os.walk(real_src, topdown=True, followlinks=False):
                    if cancel_check and cancel_check():
                        raise RuntimeError("Операция резервного копирования отменена пользователем")
                    real_root = os.path.realpath(root)
                    try:
                        st_dir = os.stat(real_root)
                    except OSError:
                        continue
                    inode_key = (st_dir.st_dev, st_dir.st_ino)
                    if inode_key in visited_inodes:
                        dirs[:] = []  # Cycle Guard: предотвращаем бесконечный цикл
                        continue
                    visited_inodes.add(inode_key)

                    try:
                        rel_dir = os.path.relpath(real_root, real_src).replace("\\", "/")
                    except ValueError:
                        rel_dir = os.path.relpath(root, real_src).replace("\\", "/")
                    if rel_dir == ".":
                        rel_dir = base_prefix
                    elif base_prefix:
                        rel_dir = f"{base_prefix}/{rel_dir}"

                    if rel_dir and rel_dir not in seen_rel_dirs and normalized_included is None:
                        seen_rel_dirs.add(rel_dir)
                        discovered_dirs.append((real_root, rel_dir, st_dir))

                    dirs.sort()
                    files.sort()
                    dir_has_included = False
                    for fn in files:
                        full_p = os.path.join(real_root, fn)
                        real_fp = os.path.realpath(full_p)
                        # Self-Inclusion Guard
                        if real_fp in (abs_output, abs_output_part) or real_fp.endswith(".rsvx.part"):
                            continue
                        if os.path.islink(full_p) or not os.path.isfile(real_fp):
                            continue
                        if normalized_included is not None and real_fp not in normalized_included:
                            continue
                        dir_has_included = True
                        rel_fp = f"{rel_dir}/{fn}".strip("/") if rel_dir else fn
                        if rel_fp in used_rel_files:
                            stem, ext_part = os.path.splitext(rel_fp)
                            dup_idx = 2
                            while f"{stem}_{dup_idx}{ext_part}" in used_rel_files:
                                dup_idx += 1
                            rel_fp = f"{stem}_{dup_idx}{ext_part}"
                        used_rel_files.add(rel_fp)
                        discovered_files.append((real_fp, rel_fp))
                    if dir_has_included and normalized_included is not None and rel_dir:
                        cur_anc = rel_dir
                        while cur_anc:
                            if cur_anc not in seen_rel_dirs:
                                seen_rel_dirs.add(cur_anc)
                                try:
                                    anc_st = os.stat(real_root) if cur_anc == rel_dir else st_dir
                                except OSError:
                                    anc_st = st_dir
                                discovered_dirs.append((real_root, cur_anc, anc_st))
                            cur_anc = os.path.dirname(cur_anc).replace("\\", "/").strip("/")

        if progress_cb:
            progress_cb(
                "analyzing",
                0.10,
                {"discovered_files": len(discovered_files), "discovered_dirs": len(discovered_dirs)},
            )

        # ------------------------------------------------------------------
        # Фаза 2: Чтение (TOCTOU Guard), деконструкция вложенных архивов и ML-анализ
        # ------------------------------------------------------------------
        file_payloads: Dict[str, bytes] = {}
        file_stats_map: Dict[str, os.stat_result] = {}
        file_orig_hashes: Dict[str, str] = {}
        file_orig_sizes: Dict[str, int] = {}
        analyzed_list: List[FileAnalysisResult] = []
        reflate_recipes: List[ReflateRecipeEntry] = []
        rel_to_reflate_id: Dict[str, int] = {}
        virtual_sub_entries: List[Tuple[str, str, bytes, str]] = []  # (parent_rel, virtual_rel, raw_bytes, blake3_hex)

        chain_dist: Dict[str, int] = {}
        chain_bytes_dist: Dict[str, int] = {}
        nested_count = 0

        for idx, (abs_p, rel_p) in enumerate(discovered_files):
            if cancel_check and cancel_check():
                raise RuntimeError("Операция резервного копирования отменена пользователем")
            try:
                raw_bytes, st_info = _read_file_with_toctou_guard(abs_p)
            except FileNotFoundError:
                # Если файл был удален на лету между Фазой 1 (os.walk) и Фазой 2, безопасно пропускаем его
                continue
            orig_b3_hex = blake3.blake3(raw_bytes).hexdigest()
            file_orig_hashes[rel_p] = orig_b3_hex
            file_orig_sizes[rel_p] = len(raw_bytes)
            file_stats_map[rel_p] = st_info

            fa = self.analyzer.analyze_bytes(raw_bytes, file_path=abs_p, rel_path=rel_p)

            # Если выбрана CHAIN_10 (вложенный контейнер) и включен Reflate — деконструируем за один проход
            if self.enable_reflate and fa.selected_chain == "CHAIN_10":
                dec = deconstruct_container(raw_bytes, filename=rel_p, depth=1)
                if dec.is_deconstructed:
                    nested_count += 1
                    recipe_id = len(reflate_recipes) + 1
                    rel_to_reflate_id[rel_p] = recipe_id
                    reflate_recipes.append(
                        ReflateRecipeEntry(
                            recipe_id=recipe_id,
                            container_type=dec.container_type,
                            payload_hex=dec.recipe_bytes.hex(),
                        )
                    )
                    # Поток для Solid-сжатия заменяется на разжатый объединенный поток контейнера
                    file_payloads[rel_p] = dec.unified_uncompressed_stream
                    # Индексируем внутренние виртуальные файлы для прямого обзора и извлечения в UI
                    for vf in dec.virtual_files:
                        v_rel = f"{rel_p}!/{vf.inner_path}"
                        virtual_sub_entries.append((rel_p, v_rel, vf.raw_bytes, vf.blake3_hex))
                else:
                    file_payloads[rel_p] = raw_bytes
            else:
                file_payloads[rel_p] = raw_bytes

            analyzed_list.append(fa)
            chain_dist[fa.selected_chain] = chain_dist.get(fa.selected_chain, 0) + 1
            chain_bytes_dist[fa.selected_chain] = (
                chain_bytes_dist.get(fa.selected_chain, 0) + len(raw_bytes)
            )

            if progress_cb and (idx % max(1, len(discovered_files) // 10) == 0):
                progress_cb(
                    "analyzing",
                    0.10 + 0.25 * ((idx + 1) / max(1, len(discovered_files))),
                    {"analyzed_files": idx + 1, "total_files": len(discovered_files)},
                )

        # ------------------------------------------------------------------
        # Фаза 3: Similarity Clustering, FastCDC дедупликация и упаковка Solid-фреймов
        # ------------------------------------------------------------------
        clusters = self.clusterer.build_clusters(analyzed_list)

        catalog = MasterCatalog(version=1)
        catalog.reflate_recipes = reflate_recipes

        # Сначала добавляем записи директорий
        next_entry_id = 1
        for _, rel_dir, st_dir in discovered_dirs:
            catalog.files.append(
                FileEntry(
                    entry_id=next_entry_id,
                    rel_path=rel_dir,
                    entry_type="dir",
                    uncompressed_size=0,
                    mtime_ns=st_dir.st_mtime_ns,
                    ctime_ns=int(getattr(st_dir, "st_ctime_ns", st_dir.st_mtime_ns)),
                    unix_mode=stat.S_IMODE(st_dir.st_mode) or 0o755,
                    uid=st_dir.st_uid,
                    gid=st_dir.st_gid,
                    blake3_hex="0" * 64,
                )
            )
            next_entry_id += 1

        # Глобальная таблица дедупликации чанков: keyed_blake3_hex -> ChunkRef
        dedup_index: Dict[str, ChunkRef] = {}
        file_chunks_map: Dict[str, List[ChunkRef]] = {}
        dedup_chunks_count = 0
        dedup_bytes_saved = 0

        total_uncompressed_bytes = sum(file_orig_sizes.values())
        total_compressed_payload_bytes = 0

        # Записываем архив во временный файл .part, затем атомарно переименовываем
        @contextlib.contextmanager
        def _atomic_part_file():
            try:
                with open(abs_output_part, "wb") as f_part:
                    yield f_part
                os.replace(abs_output_part, abs_output)
            except BaseException:
                if os.path.exists(abs_output_part):
                    try:
                        os.unlink(abs_output_part)
                    except OSError:
                        pass
                raise

        with _atomic_part_file() as out_f:
            # Резервируем 128 байт под ведущий SuperblockHeader
            out_f.write(b"\x00" * SUPERBLOCK_SIZE)

            frame_id = 1
            for c_idx, cluster in enumerate(clusters):
                if cancel_check and cancel_check():
                    raise RuntimeError("Операция резервного копирования отменена пользователем")

                raw_frame_buf = bytearray()
                cluster_file_refs: List[Tuple[FileAnalysisResult, List[ChunkRef]]] = []
                appended_per_file: List[int] = []

                for fa in cluster.files:
                    payload = file_payloads[fa.rel_path]
                    chunks_for_file: List[ChunkRef] = []
                    before_len = len(raw_frame_buf)

                    if len(payload) == 0:
                        cluster_file_refs.append((fa, []))
                        appended_per_file.append(0)
                        continue

                    # Разрезаем поток на чанки через нативный C++20 FastCDC
                    boundaries = (
                        fastcdc_chunk(payload, min_size=16384, avg_size=65536, max_size=262144)
                        if len(payload) > 65536 and self.enable_dedup
                        else [len(payload)]
                    )
                    start_off = 0
                    for end_off in boundaries:
                        chunk_slice = payload[start_off:end_off]
                        start_off = end_off
                        c_hash = blake3.blake3(
                            chunk_slice, key=keys.k_chunk_mac
                        ).hexdigest()

                        if self.enable_dedup and c_hash in dedup_index:
                            existing_ref = dedup_index[c_hash]
                            chunks_for_file.append(existing_ref)
                            dedup_chunks_count += 1
                            dedup_bytes_saved += len(chunk_slice)
                        else:
                            in_frame_off = len(raw_frame_buf)
                            raw_frame_buf.extend(chunk_slice)
                            new_ref = ChunkRef(
                                frame_id=frame_id,
                                offset_in_frame=in_frame_off,
                                length=len(chunk_slice),
                                chunk_hash_hex=c_hash,
                            )
                            if self.enable_dedup:
                                dedup_index[c_hash] = new_ref
                            chunks_for_file.append(new_ref)

                    appended_per_file.append(len(raw_frame_buf) - before_len)
                    cluster_file_refs.append((fa, chunks_for_file))
                    file_chunks_map[fa.rel_path] = chunks_for_file
                    if fa.rel_path not in rel_to_reflate_id:
                        file_payloads.pop(fa.rel_path, None)

                # Если все чанки в кластере оказались дедуплицированы с предыдущими фреймами
                if len(raw_frame_buf) == 0:
                    for fa, c_refs in cluster_file_refs:
                        st_f = file_stats_map[fa.rel_path]
                        catalog.files.append(
                            FileEntry(
                                entry_id=next_entry_id,
                                rel_path=fa.rel_path,
                                entry_type=(
                                    "reflate_container"
                                    if fa.rel_path in rel_to_reflate_id
                                    else "file"
                                ),
                                uncompressed_size=file_orig_sizes[fa.rel_path],
                                mtime_ns=st_f.st_mtime_ns,
                                ctime_ns=int(getattr(st_f, "st_ctime_ns", st_f.st_mtime_ns)),
                                unix_mode=stat.S_IMODE(st_f.st_mode) or 0o644,
                                uid=st_f.st_uid,
                                gid=st_f.st_gid,
                                blake3_hex=file_orig_hashes[fa.rel_path],
                                chunks=c_refs,
                                reflate_recipe_id=rel_to_reflate_id.get(fa.rel_path),
                                chain_code_name=fa.chain_code_name,
                            )
                        )
                        next_entry_id += 1
                    continue

                raw_frame_bytes = bytes(raw_frame_buf)
                raw_frame_b3 = blake3.blake3(raw_frame_bytes).digest()

                non_empty_segs = [seg_l for seg_l in appended_per_file if seg_l > 0]
                seg_arg = non_empty_segs if len(non_empty_segs) > 1 and sum(non_empty_segs) == len(raw_frame_bytes) else None

                # Выполняем конвейер стадий цепочки сжатия с защитой от раздувания (Zero-Inflation Guard)
                comp_payload, executed_stages = execute_pipeline_forward(
                    cluster.chain_id, raw_frame_bytes, segment_lengths=seg_arg
                )

                recipe_id = frame_id
                catalog.chain_recipes.append(
                    ChainRecipeEntry(
                        recipe_id=recipe_id,
                        code_name=cluster.chain_code_name,
                        stages=executed_stages,
                    )
                )

                # Подготавливаем 104-байтовый заголовок SolidFrameHeader и 34-байтовый AAD
                frame_header = SolidFrameHeader(
                    frame_id=frame_id,
                    chain_recipe_id=recipe_id,
                    frame_flags=1 if keys.cipher_id != CIPHER_NONE else 0,
                    dict_id=0,
                    uncompressed_size=len(raw_frame_bytes),
                    compressed_size=len(comp_payload),
                    uncompressed_blake3=raw_frame_b3,
                    nonce_iv=b"\x00" * 24,
                    poly1305_or_gcm_tag=b"\x00" * 16,
                )
                aad_34 = frame_header.build_aad(archive_uuid)
                ciphertext, nonce_24, tag_16 = encrypt_frame_payload(
                    cipher_id=keys.cipher_id,
                    k_data=keys.k_data,
                    frame_id=frame_id,
                    plaintext=comp_payload,
                    aad_34=aad_34,
                )
                frame_header.compressed_size = len(ciphertext)
                frame_header.nonce_iv = nonce_24
                frame_header.poly1305_or_gcm_tag = tag_16

                byte_offset = out_f.tell()
                out_f.write(frame_header.pack())
                out_f.write(ciphertext)
                total_compressed_payload_bytes += len(ciphertext)

                catalog.frames.append(
                    FrameLocator(
                        frame_id=frame_id,
                        byte_offset=byte_offset,
                        compressed_size=len(ciphertext),
                        uncompressed_size=len(raw_frame_bytes),
                        chain_recipe_id=recipe_id,
                        uncompressed_blake3_hex=raw_frame_b3.hex(),
                    )
                )

                for fa, c_refs in cluster_file_refs:
                    st_f = file_stats_map[fa.rel_path]
                    catalog.files.append(
                        FileEntry(
                            entry_id=next_entry_id,
                            rel_path=fa.rel_path,
                            entry_type=(
                                "reflate_container"
                                if fa.rel_path in rel_to_reflate_id
                                else "file"
                            ),
                            uncompressed_size=file_orig_sizes[fa.rel_path],
                            mtime_ns=st_f.st_mtime_ns,
                            ctime_ns=int(getattr(st_f, "st_ctime_ns", st_f.st_mtime_ns)),
                            unix_mode=stat.S_IMODE(st_f.st_mode) or 0o644,
                            uid=st_f.st_uid,
                            gid=st_f.st_gid,
                            blake3_hex=file_orig_hashes[fa.rel_path],
                            chunks=c_refs,
                            reflate_recipe_id=rel_to_reflate_id.get(fa.rel_path),
                            chain_code_name=fa.chain_code_name,
                        )
                    )
                    next_entry_id += 1

                frame_id += 1
                if progress_cb:
                    progress_cb(
                        "compressing",
                        0.35 + 0.55 * ((c_idx + 1) / max(1, len(clusters))),
                        {"completed_frames": c_idx + 1, "total_frames": len(clusters)},
                    )

            # Если есть виртуальные внутренние файлы из деконструированных контейнеров (.zip/.docx/.tar.gz),
            # отображаем их напрямую на поддиапазоны чанков родительского Solid-фрейма (Zero-Copy Sub-Chunking)
            # без дублирования байт в архиве .rsvx!
            if virtual_sub_entries:
                v_buf = bytearray()
                v_refs_list: List[Tuple[str, str, int, str, List[ChunkRef]]] = []
                v_frame_id = frame_id
                for parent_rel, v_rel, v_bytes, v_b3_hex in virtual_sub_entries:
                    if len(v_bytes) == 0:
                        v_refs_list.append((parent_rel, v_rel, 0, v_b3_hex, []))
                        continue

                    parent_payload = file_payloads.get(parent_rel, b"")
                    parent_chunks = file_chunks_map.get(parent_rel, [])
                    pos_in_parent = parent_payload.find(v_bytes) if parent_chunks else -1

                    if pos_in_parent != -1:
                        mapped_chunks: List[ChunkRef] = []
                        cur_file_off = 0
                        v_start = pos_in_parent
                        v_end = pos_in_parent + len(v_bytes)
                        for p_cref in parent_chunks:
                            c_start = cur_file_off
                            c_end = cur_file_off + p_cref.length
                            cur_file_off = c_end
                            if c_end <= v_start or c_start >= v_end:
                                continue
                            ov_start = max(c_start, v_start)
                            ov_end = min(c_end, v_end)
                            sub_off_in_frame = p_cref.offset_in_frame + (ov_start - c_start)
                            sub_len = ov_end - ov_start
                            sub_slice = parent_payload[ov_start:ov_end]
                            sub_hash = blake3.blake3(sub_slice, key=keys.k_chunk_mac).hexdigest()
                            sub_ref = ChunkRef(
                                frame_id=p_cref.frame_id,
                                offset_in_frame=sub_off_in_frame,
                                length=sub_len,
                                chunk_hash_hex=sub_hash,
                            )
                            if self.enable_dedup and sub_hash not in dedup_index:
                                dedup_index[sub_hash] = sub_ref
                            mapped_chunks.append(sub_ref)
                        v_refs_list.append((parent_rel, v_rel, len(v_bytes), v_b3_hex, mapped_chunks))
                        continue

                    c_hash = blake3.blake3(v_bytes, key=keys.k_chunk_mac).hexdigest()
                    if self.enable_dedup and c_hash in dedup_index:
                        cref = dedup_index[c_hash]
                    else:
                        off = len(v_buf)
                        v_buf.extend(v_bytes)
                        cref = ChunkRef(
                            frame_id=v_frame_id,
                            offset_in_frame=off,
                            length=len(v_bytes),
                            chunk_hash_hex=c_hash,
                        )
                        if self.enable_dedup:
                            dedup_index[c_hash] = cref
                    v_refs_list.append((parent_rel, v_rel, len(v_bytes), v_b3_hex, [cref]))

                if len(v_buf) > 0:
                    raw_v_bytes = bytes(v_buf)
                    raw_v_b3 = blake3.blake3(raw_v_bytes).digest()
                    comp_v, exec_v = execute_pipeline_forward("CHAIN_02", raw_v_bytes)
                    v_recipe_id = v_frame_id
                    catalog.chain_recipes.append(
                        ChainRecipeEntry(
                            recipe_id=v_recipe_id,
                            code_name="VIRTUAL_INNER_INDEX",
                            stages=exec_v,
                        )
                    )
                    fh = SolidFrameHeader(
                        frame_id=v_frame_id,
                        chain_recipe_id=v_recipe_id,
                        frame_flags=1 if keys.cipher_id != CIPHER_NONE else 0,
                        dict_id=0,
                        uncompressed_size=len(raw_v_bytes),
                        compressed_size=len(comp_v),
                        uncompressed_blake3=raw_v_b3,
                    )
                    aad_34 = fh.build_aad(archive_uuid)
                    ct, nonce_24, tag_16 = encrypt_frame_payload(
                        cipher_id=keys.cipher_id,
                        k_data=keys.k_data,
                        frame_id=v_frame_id,
                        plaintext=comp_v,
                        aad_34=aad_34,
                    )
                    fh.compressed_size = len(ct)
                    fh.nonce_iv = nonce_24
                    fh.poly1305_or_gcm_tag = tag_16
                    b_off = out_f.tell()
                    out_f.write(fh.pack())
                    out_f.write(ct)
                    total_compressed_payload_bytes += len(ct)
                    catalog.frames.append(
                        FrameLocator(
                            frame_id=v_frame_id,
                            byte_offset=b_off,
                            compressed_size=len(ct),
                            uncompressed_size=len(raw_v_bytes),
                            chain_recipe_id=v_recipe_id,
                            uncompressed_blake3_hex=raw_v_b3.hex(),
                        )
                    )
                    frame_id += 1

                for parent_rel, v_rel, v_sz, v_b3_hex, crefs in v_refs_list:
                    parent_st = file_stats_map.get(parent_rel)
                    mtime_ns = parent_st.st_mtime_ns if parent_st else int(time.time() * 1e9)
                    catalog.files.append(
                        FileEntry(
                            entry_id=next_entry_id,
                            rel_path=v_rel,
                            entry_type="virtual_inner_file",
                            uncompressed_size=v_sz,
                            mtime_ns=mtime_ns,
                            ctime_ns=mtime_ns,
                            unix_mode=0o644,
                            uid=0,
                            gid=0,
                            blake3_hex=v_b3_hex,
                            chunks=crefs if v_sz > 0 else [],
                            chain_code_name="NESTED_REFLATE_INNER",
                        )
                    )
                    next_entry_id += 1

            # ------------------------------------------------------------------
            # Фаза 4: Запись сжатого и зашифрованного MasterCatalog + TailSuperblock + SuperblockHeader
            # ------------------------------------------------------------------
            raw_cat_bytes = catalog.pack_compressed()
            cat_frame_id = 0xFFFFFFFFFFFFFFFF
            cat_aad = (
                archive_uuid
                + cat_frame_id.to_bytes(8, "little")
                + (0).to_bytes(2, "little")
                + len(raw_cat_bytes).to_bytes(8, "little")
            )
            if keys.cipher_id != CIPHER_NONE:
                enc_cat, cat_nonce, cat_tag = encrypt_frame_payload(
                    cipher_id=keys.cipher_id,
                    k_data=keys.k_meta,
                    frame_id=cat_frame_id,
                    plaintext=raw_cat_bytes,
                    aad_34=cat_aad,
                )
                catalog_blob = cat_nonce + cat_tag + enc_cat
            else:
                catalog_blob = raw_cat_bytes

            catalog_offset = out_f.tell()
            out_f.write(catalog_blob)
            catalog_size = len(catalog_blob)

            merkle_root = compute_merkle_root(catalog)
            tail_sb = TailSuperblock(
                generation_id=1,
                total_frames=len(catalog.frames),
                total_uncompressed_bytes=total_uncompressed_bytes,
                total_compressed_bytes=total_compressed_payload_bytes,
                merkle_root_blake3=merkle_root,
            )
            out_f.write(tail_sb.pack())

            flags = FLAG_SOLID_MODE
            if keys.cipher_id != CIPHER_NONE:
                flags |= FLAG_ENCRYPTED
            if reflate_recipes:
                flags |= FLAG_HAS_REFLATE_DIRS

            superblock = SuperblockHeader(
                version_major=1,
                version_minor=0,
                flags=flags,
                archive_uuid=archive_uuid,
                created_utc_ns=int(time.time() * 1e9),
                kdf_id=keys.kdf_id,
                aead_cipher=keys.cipher_id,
                argon2_mem_mib=keys.argon2_mem_mib,
                argon2_iters=keys.argon2_iters,
                argon2_lanes=keys.argon2_lanes,
                kdf_salt=keys.kdf_salt,
                wrapped_master_key=keys.wrapped_master_key,
                catalog_offset=catalog_offset,
                catalog_size=catalog_size,
            )
            out_f.seek(0)
            out_f.write(superblock.pack())
            out_f.flush()
            os.fsync(out_f.fileno())

        archive_file_bytes = os.path.getsize(abs_output)
        elapsed = time.perf_counter() - t0

        effective_comp = max(1, total_compressed_payload_bytes)
        ratio = (
            total_uncompressed_bytes / effective_comp if total_uncompressed_bytes > 0 else 1.0
        )
        savings_pct = (
            (1.0 - (total_compressed_payload_bytes / total_uncompressed_bytes)) * 100.0
            if total_uncompressed_bytes > 0
            else 0.0
        )

        if progress_cb:
            progress_cb("completed", 1.0, {"archive_path": abs_output})

        return BackupStats(
            archive_path=abs_output,
            archive_uuid_hex=archive_uuid.hex(),
            total_files=len(analyzed_list),
            total_dirs=len(discovered_dirs),
            nested_containers_deconstructed=nested_count,
            virtual_inner_files_indexed=len(virtual_sub_entries),
            deduplicated_chunks=dedup_chunks_count,
            deduplicated_bytes=dedup_bytes_saved,
            uncompressed_bytes=total_uncompressed_bytes,
            compressed_bytes=total_compressed_payload_bytes,
            archive_file_bytes=archive_file_bytes,
            compression_ratio=ratio,
            space_savings_pct=savings_pct,
            elapsed_sec=elapsed,
            chain_distribution=chain_dist,
            chain_bytes_distribution=chain_bytes_dist,
            merkle_root_hex=merkle_root.hex(),
            encrypted=keys.cipher_id != CIPHER_NONE,
        )


class RestoreCoordinator:
    """
    Движок побитового восстановления и выборочной распаковки архивов `.rsvx` (Этап 5.2 плана).
    """

    def inspect_archive(
        self,
        archive_path: str,
        password: Optional[str] = None,
    ) -> Tuple[SuperblockHeader, TailSuperblock, MasterCatalog, KeyHierarchy]:
        abs_arch = os.path.abspath(archive_path)
        if not os.path.isfile(abs_arch):
            raise FileNotFoundError(f"Архив не найден: {archive_path}")
        file_size = os.path.getsize(abs_arch)
        if file_size < SUPERBLOCK_SIZE + TAIL_SUPERBLOCK_SIZE:
            raise ValueError("Файл архива поврежден или усечен (размер меньше 192 байт)")

        with open(abs_arch, "rb") as f:
            sb_raw = f.read(SUPERBLOCK_SIZE)
            sb = SuperblockHeader.unpack(sb_raw)

            if (
                sb.catalog_offset < SUPERBLOCK_SIZE
                or sb.catalog_size <= 0
                or sb.catalog_offset + sb.catalog_size > file_size - TAIL_SUPERBLOCK_SIZE
            ):
                raise ValueError("Повреждены смещение или размер MasterCatalog в SuperblockHeader")

            f.seek(-TAIL_SUPERBLOCK_SIZE, os.SEEK_END)
            tail_raw = f.read(TAIL_SUPERBLOCK_SIZE)
            tail = TailSuperblock.unpack(tail_raw)

            keys = unlock_key_hierarchy(
                cipher_id=sb.aead_cipher,
                kdf_id=sb.kdf_id,
                kdf_salt=sb.kdf_salt,
                argon2_mem_mib=sb.argon2_mem_mib,
                argon2_iters=sb.argon2_iters,
                argon2_lanes=sb.argon2_lanes,
                wrapped_master_key=sb.wrapped_master_key,
                password=password,
            )

            f.seek(sb.catalog_offset)
            cat_blob = f.read(sb.catalog_size)
            if len(cat_blob) != sb.catalog_size:
                raise ValueError("Усечен блок MasterCatalog в архиве")
            if sb.aead_cipher != CIPHER_NONE:
                if len(cat_blob) < 40:
                    raise ValueError("Поврежден зашифрованный блок MasterCatalog (меньше 40 байт)")
                cat_nonce = cat_blob[:24]
                cat_tag = cat_blob[24:40]
                enc_cat = cat_blob[40:]
                # Вычисляем длину открытого каталога (равна длине шифротекста для потокового AEAD)
                cat_frame_id = 0xFFFFFFFFFFFFFFFF
                cat_aad = (
                    sb.archive_uuid
                    + cat_frame_id.to_bytes(8, "little")
                    + (0).to_bytes(2, "little")
                    + len(enc_cat).to_bytes(8, "little")
                )
                raw_cat_bytes = decrypt_frame_payload(
                    cipher_id=sb.aead_cipher,
                    k_data=keys.k_meta,
                    nonce_24=cat_nonce,
                    ciphertext=enc_cat,
                    tag_16=cat_tag,
                    aad_34=cat_aad,
                )
            else:
                raw_cat_bytes = cat_blob

            catalog = MasterCatalog.unpack_compressed(raw_cat_bytes)
            computed_merkle = compute_merkle_root(catalog)
            if computed_merkle != tail.merkle_root_blake3:
                raise ValueError(
                    "Нарушена целостность MasterCatalog: корень дерева Меркла BLAKE3 не совпадает!"
                )

            return sb, tail, catalog, keys

    def verify_archive(
        self,
        archive_path: str,
        password: Optional[str] = None,
    ) -> Tuple[SuperblockHeader, TailSuperblock, MasterCatalog]:
        """
        Выполняет полную криптографическую проверку архива `.rsvx` без записи на диск:
        1) Проверяет CRC64-NVME для SuperblockHeader (128 Б) и TailSuperblock (64 Б);
        2) Проверяет AEAD-тег / BLAKE3-корень Меркла для MasterCatalog;
        3) Дешифрует и разжимает КАЖДЫЙ Solid-фрейм архива, сверяя 34-байтный AAD и 256-битный BLAKE3-хэш.
        """
        sb, tail, catalog, keys = self.inspect_archive(archive_path, password=password)
        recipes_by_id = {cr.recipe_id: cr for cr in catalog.chain_recipes}
        abs_arch = os.path.abspath(archive_path)
        with open(abs_arch, "rb") as f:
            for fl in catalog.frames:
                f.seek(fl.byte_offset)
                raw_hdr = f.read(SOLID_FRAME_HEADER_SIZE)
                fhdr = SolidFrameHeader.unpack(raw_hdr)
                ct = f.read(fhdr.compressed_size)
                if len(ct) != fhdr.compressed_size:
                    raise ValueError(f"Усечен Solid-фрейм #{fhdr.frame_id}")
                aad = fhdr.build_aad(sb.archive_uuid)
                comp_payload = decrypt_frame_payload(
                    cipher_id=sb.aead_cipher,
                    k_data=keys.k_data,
                    nonce_24=fhdr.nonce_iv,
                    ciphertext=ct,
                    tag_16=fhdr.poly1305_or_gcm_tag,
                    aad_34=aad,
                )
                recipe = recipes_by_id[fhdr.chain_recipe_id]
                raw_frame = execute_pipeline_inverse(comp_payload, recipe.stages)
                if blake3.blake3(raw_frame).digest() != fhdr.uncompressed_blake3:
                    raise ValueError(f"Несовпадение BLAKE3 разжатого Solid-фрейма #{fhdr.frame_id}")
        return sb, tail, catalog

    def restore(
        self,
        archive_path: str,
        destination_path: str,
        password: Optional[str] = None,
        selected_paths: Optional[List[str]] = None,
        include_virtual_inner: bool = False,
        progress_cb: Optional[Callable[[str, float, Dict[str, Any]], None]] = None,
    ) -> RestoreStats:
        """
        Распаковывает весь архив `.rsvx` или выбранные пользователем файлы/папки (`selected_paths`)
        в указанную директорию `destination_path` с гарантией 100% побитовой идентичности (`BLAKE3`).
        Поддерживает:
        - полную реконструкцию деконструированных вложенных контейнеров (`.zip`, `.docx`, `.tar.gz`, `.pdf`);
        - прямое выборочное извлечение отдельных файлов изнутри вложенных архивов (`outer.zip!/inner/file.txt`).
        """
        t0 = time.perf_counter()
        sb, tail, catalog, keys = self.inspect_archive(archive_path, password=password)
        abs_dest = os.path.realpath(os.path.abspath(destination_path))
        os.makedirs(abs_dest, exist_ok=True)

        # Нормализуем фильтр selected_paths
        norm_selected: Optional[Set[str]] = None
        if selected_paths:
            cleaned_sel = {
                p.replace("\\", "/").strip().strip("/")
                for p in selected_paths
                if p and p.replace("\\", "/").strip().strip("/")
            }
            norm_selected = cleaned_sel if cleaned_sel else None

        def _matches_selection(entry: FileEntry) -> bool:
            if norm_selected is None:
                # При полной распаковке архива восстанавливаем все основные файлы и контейнеры,
                # а виртуальные внутренние записи уже входят внутрь реконструируемых контейнеров
                if entry.entry_type == "virtual_inner_file" and not include_virtual_inner:
                    return False
                return True
            ep = entry.rel_path.replace("\\", "/").strip("/")
            for sel in norm_selected:
                if ep == sel or ep.startswith(sel + "/") or ep.startswith(sel + "!/"):
                    if entry.entry_type == "virtual_inner_file" and "!" not in sel and not include_virtual_inner:
                        return False
                    return True
            return False

        target_entries = [e for e in catalog.files if _matches_selection(e)]

        # Определяем, какие именно Solid-фреймы нужно распаковать (Minimal Solid Frame Covering Set)
        needed_frame_ids: Set[int] = set()
        for e in target_entries:
            for ch in e.chunks:
                needed_frame_ids.add(ch.frame_id)

        frame_loc_map: Dict[int, FrameLocator] = {fl.frame_id: fl for fl in catalog.frames}
        chain_recipe_map: Dict[int, ChainRecipeEntry] = {
            cr.recipe_id: cr for cr in catalog.chain_recipes
        }
        reflate_recipe_map: Dict[int, ReflateRecipeEntry] = {
            rr.recipe_id: rr for rr in catalog.reflate_recipes
        }

        # Кэш разжатых Solid-фреймов
        unpacked_frames: Dict[int, bytes] = {}
        with open(os.path.abspath(archive_path), "rb") as arch_f:
            sorted_fids = sorted(needed_frame_ids)
            for idx, fid in enumerate(sorted_fids):
                fl = frame_loc_map[fid]
                arch_f.seek(fl.byte_offset)
                fh_raw = arch_f.read(104)
                fh = SolidFrameHeader.unpack(fh_raw)
                ciphertext = arch_f.read(fh.compressed_size)

                aad_34 = fh.build_aad(sb.archive_uuid)
                comp_payload = decrypt_frame_payload(
                    cipher_id=sb.aead_cipher,
                    k_data=keys.k_data,
                    nonce_24=fh.nonce_iv,
                    ciphertext=ciphertext,
                    tag_16=fh.poly1305_or_gcm_tag,
                    aad_34=aad_34,
                )

                recipe = chain_recipe_map[fh.chain_recipe_id]
                raw_frame = execute_pipeline_inverse(comp_payload, recipe.stages)
                if blake3.blake3(raw_frame).digest() != fh.uncompressed_blake3:
                    raise ValueError(
                        f"Ошибка верификации BLAKE3 для Solid-фрейма #{fid}!"
                    )
                unpacked_frames[fid] = raw_frame
                if progress_cb:
                    progress_cb(
                        "unpacking_frames",
                        0.5 * ((idx + 1) / max(1, len(sorted_fids))),
                        {"unpacked_frames": idx + 1, "total_frames": len(sorted_fids)},
                    )

        restored_files = 0
        restored_dirs = 0
        restored_bytes = 0
        verified_blake3_files = 0
        reconstructed_containers = 0
        restored_paths_list: List[str] = []

        # Восстанавливаем директории (временно гарантируя права 0o700 владельцу для распаковки вложенных файлов,
        # включая родительские директории при выборочном извлечении файла внутрь существующей 0o555 папки)
        dir_entries_by_rel: Dict[str, FileEntry] = {
            d.rel_path.replace("\\", "/").strip("/"): d
            for d in catalog.files
            if d.entry_type == "dir"
        }
        touched_dirs: Dict[str, Tuple[int, int]] = {}  # target_dir_abs -> (unix_mode, mtime_ns)

        for e in target_entries:
            if e.entry_type == "dir":
                target_dir = sanitize_relative_path(e.rel_path, abs_dest)
                os.makedirs(target_dir, exist_ok=True)
                mode = e.unix_mode or 0o755
                touched_dirs[target_dir] = (mode, e.mtime_ns)
                try:
                    os.chmod(target_dir, mode | 0o700)
                except OSError:
                    pass
                restored_dirs += 1

        # Восстанавливаем файлы и реконструируем вложенные контейнеры
        file_entries = [e for e in target_entries if e.entry_type != "dir"]
        for idx, e in enumerate(file_entries):
            target_file_path = sanitize_relative_path(
                e.rel_path,
                abs_dest,
                is_virtual=(e.entry_type == "virtual_inner_file"),
            )
            parent_dir = os.path.dirname(target_file_path)
            # 1) Если родительские директории уже существуют и имеют режим 0o555, временно открываем 0o700
            cur_anc = parent_dir
            while cur_anc and cur_anc != abs_dest and os.path.commonpath([abs_dest, cur_anc]) == abs_dest:
                if os.path.isdir(cur_anc):
                    try:
                        st_anc = os.stat(cur_anc)
                        anc_rel = os.path.relpath(cur_anc, abs_dest).replace("\\", "/").strip("/")
                        cat_dir = dir_entries_by_rel.get(anc_rel)
                        orig_mode = (cat_dir.unix_mode if cat_dir else stat.S_IMODE(st_anc.st_mode)) or 0o755
                        orig_mtime = cat_dir.mtime_ns if cat_dir else st_anc.st_mtime_ns
                        touched_dirs.setdefault(cur_anc, (orig_mode, orig_mtime))
                        os.chmod(cur_anc, orig_mode | 0o700)
                    except OSError:
                        pass
                cur_anc = os.path.dirname(cur_anc)

            os.makedirs(parent_dir, exist_ok=True)

            # 2) Регистрируем вновь созданные родительские директории из каталога архива (для выборочной распаковки)
            cur_anc = parent_dir
            while cur_anc and cur_anc != abs_dest and os.path.commonpath([abs_dest, cur_anc]) == abs_dest:
                if cur_anc not in touched_dirs and os.path.isdir(cur_anc):
                    anc_rel = os.path.relpath(cur_anc, abs_dest).replace("\\", "/").strip("/")
                    cat_dir = dir_entries_by_rel.get(anc_rel)
                    if cat_dir is not None:
                        touched_dirs[cur_anc] = (cat_dir.unix_mode or 0o755, cat_dir.mtime_ns)
                cur_anc = os.path.dirname(cur_anc)

            # Собираем поток из чанков
            assembled = bytearray()
            for ch in e.chunks:
                frame_buf = unpacked_frames[ch.frame_id]
                chunk_slice = frame_buf[ch.offset_in_frame : ch.offset_in_frame + ch.length]
                if len(chunk_slice) != ch.length:
                    raise ValueError(
                        f"Поврежден индекс чанка для файла {e.rel_path!r}: "
                        f"expected {ch.length} B, got {len(chunk_slice)} B"
                    )
                assembled.extend(chunk_slice)

            final_bytes = bytes(assembled)

            # Если это деконструированный контейнер (CHAIN_10 Reflate) — собираем побитово идентичный контейнер
            if e.entry_type == "reflate_container" and e.reflate_recipe_id is not None:
                r_entry = reflate_recipe_map[e.reflate_recipe_id]
                final_bytes = reconstruct_container(
                    final_bytes, bytes.fromhex(r_entry.payload_hex)
                )
                reconstructed_containers += 1

            # Проверяем 256-битный BLAKE3-хэш исходного файла
            actual_b3_hex = blake3.blake3(final_bytes).hexdigest()
            if actual_b3_hex != e.blake3_hex:
                raise ValueError(
                    f"Нарушена побитовая идентичность файла {e.rel_path!r}: "
                    f"expected BLAKE3={e.blake3_hex[:16]}..., actual={actual_b3_hex[:16]}..."
                )
            verified_blake3_files += 1

            # Атомарная потокобезопасная запись через временный файл .reserv_tmp
            tmp_path = f"{target_file_path}.reserv_tmp.{os.getpid()}.{threading.get_ident()}"
            try:
                with open(tmp_path, "wb") as wf:
                    wf.write(final_bytes)
                    wf.flush()
                    os.fsync(wf.fileno())
                try:
                    os.chmod(tmp_path, e.unix_mode or 0o644)
                    os.utime(tmp_path, ns=(e.mtime_ns, e.mtime_ns))
                except OSError:
                    pass
                os.replace(tmp_path, target_file_path)
            except BaseException:
                if os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                raise

            restored_files += 1
            restored_bytes += len(final_bytes)
            restored_paths_list.append(target_file_path)

            if progress_cb:
                progress_cb(
                    "restoring_files",
                    0.5 + 0.5 * ((idx + 1) / max(1, len(file_entries))),
                    {"restored_files": restored_files, "total_files": len(file_entries)},
                )

        # Восстанавливаем финальные права и mtime всех затронутых директорий снизу вверх
        for target_dir, (orig_mode, orig_mtime_ns) in sorted(
            touched_dirs.items(),
            key=lambda kv: len(kv[0]),
            reverse=True,
        ):
            try:
                os.chmod(target_dir, orig_mode or 0o755)
                if orig_mtime_ns > 0:
                    os.utime(target_dir, ns=(orig_mtime_ns, orig_mtime_ns))
            except OSError:
                pass

        elapsed = time.perf_counter() - t0
        return RestoreStats(
            archive_path=os.path.abspath(archive_path),
            destination_path=abs_dest,
            restored_files=restored_files,
            restored_dirs=restored_dirs,
            restored_bytes=restored_bytes,
            verified_blake3_files=verified_blake3_files,
            reconstructed_nested_containers=reconstructed_containers,
            elapsed_sec=elapsed,
            restored_paths=restored_paths_list,
        )
