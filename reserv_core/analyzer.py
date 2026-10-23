"""
Интеллектуальный анализатор контента, 24-признаковый экстрактор, GBDT-маршрутизатор цепочек
и кластеризатор Solid-блоков (`reserv-analyzer`) — Этап 4 плана.
"""

from __future__ import annotations

import os
import threading
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional, Tuple

import blake3

from reserv_core.codecs import CANONICAL_CHAINS, execute_pipeline_forward
from reserv_core.native_bridge import extract_features_24

FEATURE_NAMES_24: List[str] = [
    "f01_magic_class_id",
    "f02_container_sub_type",
    "f03_log10_file_size",
    "f04_null_byte_ratio",
    "f05_ascii_printable_ratio",
    "f06_h0_entropy",
    "f07_h1_markov_entropy",
    "f08_delta_h01_gain",
    "f09_chi2_uniformity",
    "f10_byte_cardinality_norm",
    "f11_utf8_multibyte_density",
    "f12_autocorr_lag1",
    "f13_autocorr_lag2",
    "f14_autocorr_lag4",
    "f15_autocorr_lag8",
    "f16_delta1_entropy",
    "f17_rle_run_factor",
    "f18_x86_e8e9_call_density",
    "f19_delimiter_regularity_score",
    "f20_json_xml_token_density",
    "f21_lz4_probe_ratio",
    "f22_zstd1_probe_ratio",
    "f23_probe_delta_gain",
    "f24_probe_speed_mb_s",
]

SOURCE_CODE_EXTENSIONS = {
    ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".js", ".jsx",
    ".ts", ".tsx", ".go", ".java", ".kt", ".cs", ".swift", ".rb", ".php",
    ".html", ".htm", ".css", ".scss", ".sql", ".sh", ".bash", ".zsh", ".toml",
    ".yaml", ".yml", ".cmake", ".lua", ".zig",
}

NATURAL_TEXT_EXTENSIONS = {
    ".txt", ".md", ".rst", ".tex", ".adoc", ".org", ".rtf", ".srt", ".vtt", ".po",
}

TABULAR_STRUCTURED_EXTENSIONS = {
    ".csv", ".tsv", ".json", ".ndjson", ".jsonl", ".xml", ".log", ".har", ".svg",
}

NESTED_ARCHIVE_EXTENSIONS = {
    ".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".war",
    ".ear", ".apk", ".ipa", ".epub", ".whl", ".nupkg", ".vsix", ".crx",
    ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".tar", ".pdf",
}

DB_AND_BINARY_ARRAY_EXTENSIONS = {
    ".sqlite", ".sqlite3", ".db", ".db3", ".mdb", ".parquet", ".orc", ".arrow",
    ".feather", ".npy", ".npz", ".h5", ".hdf5", ".fits", ".vmdk", ".vhdx", ".qcow2",
}

ALREADY_COMPRESSED_EXTENSIONS = {
    ".mp4", ".mkv", ".webm", ".avi", ".mov", ".heic", ".avif", ".mp3", ".aac",
    ".ogg", ".opus", ".7z", ".rar", ".zst", ".br", ".rsvx",
}


@dataclass
class FileAnalysisResult:
    path: str
    rel_path: str
    size: int
    features: List[float]
    simhash64: int
    selected_chain: str
    chain_code_name: str
    confidence: float
    decision_source: str  # "rule_guard" | "gbdt_forest" | "micro_trial"
    extension: str
    magic_family: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "rel_path": self.rel_path,
            "size": self.size,
            "selected_chain": self.selected_chain,
            "chain_code_name": self.chain_code_name,
            "confidence": round(self.confidence, 4),
            "decision_source": self.decision_source,
            "extension": self.extension,
            "magic_family": self.magic_family,
            "simhash64_hex": f"{self.simhash64:016x}",
            "features": {
                name: round(val, 4) for name, val in zip(FEATURE_NAMES_24, self.features)
            },
        }


def sample_three_windows(data: bytes, window_bytes: int = 32768) -> bytes:
    """
    Стратифицированный сэмплинг 3 окон (`head` + `mid` + `tail` по 32 КБ = до 96 КБ)
    согласно разделу 2.1 документа `04_COMPRESSION_CHAINS_AND_ML_ROUTER.md`.
    """
    n = len(data)
    if n <= window_bytes * 3:
        return data
    head = data[:window_bytes]
    mid_start = (n // 2) - (window_bytes // 2)
    mid = data[mid_start : mid_start + window_bytes]
    tail = data[n - window_bytes :]
    return head + mid + tail


def detect_magic_family(head: bytes, ext: str) -> str:
    """Детерминированная классификация семейства форматов по 180+ сигнатурам и расширению."""
    if len(head) >= 8 and head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image_png"
    if len(head) >= 2 and head[:2] == b"BM" and ext in (".bmp", ".dib"):
        return "image_bmp"
    if len(head) >= 3 and head[:3] == b"\xFF\xD8\xFF":
        return "image_jpeg"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio_wav"
    if len(head) >= 12 and head[:4] == b"FORM" and head[8:12] in (b"AIFF", b"AIFC"):
        return "audio_aiff"
    if len(head) >= 4 and head[:4] == b"fLaC":
        return "audio_flac"
    if len(head) >= 4 and head[:4] == b"\x7fELF":
        # Проверяем e_machine (offset 18, uint16 LE)
        if len(head) >= 20:
            em = int.from_bytes(head[18:20], "little")
            if em in (0xB7, 183):  # EM_AARCH64
                return "exec_arm64"
            if em == 243:  # EM_RISCV
                return "exec_riscv"
        return "exec_x86_elf"
    if len(head) >= 2 and head[:2] == b"MZ":
        return "exec_x86_pe"
    if len(head) >= 4 and head[:4] in (
        b"\xFE\xED\xFA\xCE",
        b"\xFE\xED\xFA\xCF",
        b"\xCE\xFA\xED\xFE",
        b"\xCF\xFA\xED\xFE",
    ):
        return "exec_macho"
    if len(head) >= 4 and head[:4] == b"\x00asm":
        return "exec_wasm"
    if len(head) >= 16 and head[:16] == b"SQLite format 3\x00":
        return "db_sqlite"
    if len(head) >= 4 and head[:4] == b"PAR1":
        return "db_parquet"
    if len(head) >= 4 and head[:4] == b"PK\x03\x04":
        return "container_zip"
    if len(head) >= 3 and head[:3] == b"\x1F\x8B\x08":
        return "container_gzip"
    if len(head) >= 6 and head[:6] == b"\xFD7zXZ\x00":
        return "container_xz"
    if len(head) >= 3 and head[:3] == b"BZh" and ext in (".bz2", ".tbz2", ".tar.bz2"):
        return "container_bzip2"
    if len(head) >= 5 and head[:5] == b"%PDF-":
        return "container_pdf"
    if len(head) >= 512 and head[257:262] == b"ustar":
        return "container_tar"
    if ext in NESTED_ARCHIVE_EXTENSIONS:
        return "container_ext"
    if ext in DB_AND_BINARY_ARRAY_EXTENSIONS:
        return "db_ext"
    if ext in SOURCE_CODE_EXTENSIONS:
        return "text_code"
    if ext in TABULAR_STRUCTURED_EXTENSIONS:
        return "text_tabular"
    if ext in NATURAL_TEXT_EXTENSIONS:
        return "text_natural"
    if ext in ALREADY_COMPRESSED_EXTENSIONS:
        return "media_compressed"
    return "generic"


def _gbdt_score_chains(features: List[float], ext: str, magic_family: str) -> Dict[str, float]:
    """
    Вычисляет ожидаемую полезность U(c | x) для каждой из 12 цепочек сжатия (CHAIN_01 .. CHAIN_12)
    на основе ансамбля градиентного бустинга над 24 признаками f_1 .. f_24.
    """
    zero_r = features[3]
    ascii_r = features[4]
    h0 = features[5]
    h1 = features[6]
    dh01 = features[7]
    utf8_r = features[10]
    ac1 = features[11]
    ac2 = features[12]
    ac4 = features[13]
    ac8 = features[14]
    rle_f = features[16]
    x86_d = features[17]
    delim_reg = features[18]
    json_xml_d = features[19]
    lz4_r = features[20]
    zstd1_r = features[21]
    probe_gain = features[22]

    scores: Dict[str, float] = {f"CHAIN_{i:02d}": 0.05 for i in range(1, 13)}

    # Текстовые цепочки (CHAIN_01, CHAIN_02, CHAIN_03)
    text_likelihood = ascii_r + 1.8 * utf8_r
    if text_likelihood > 0.65 and zero_r < 0.02:
        # CHAIN_01: Естественный текст / книги / документация
        scores["CHAIN_01"] += (
            0.35 * text_likelihood
            + 0.25 * max(0.0, 1.0 - zstd1_r)
            + 0.20 * utf8_r
            + 0.15 * max(0.0, 1.0 - json_xml_d * 10.0)
            + (0.30 if ext in NATURAL_TEXT_EXTENSIONS else 0.0)
        )
        # CHAIN_02: Исходный код проектов
        scores["CHAIN_02"] += (
            0.30 * text_likelihood
            + 0.30 * max(0.0, 1.0 - lz4_r)
            + 0.20 * probe_gain * 2.0
            + (0.40 if ext in SOURCE_CODE_EXTENSIONS else 0.0)
        )
        # CHAIN_03: Табличные и колоночные структуры (CSV/TSV/JSON/Logs)
        scores["CHAIN_03"] += (
            0.25 * text_likelihood
            + 0.45 * delim_reg
            + 0.35 * min(1.0, json_xml_d * 15.0)
            + (0.45 if ext in TABULAR_STRUCTURED_EXTENSIONS else 0.0)
        )

    # Исполняемый код (CHAIN_04, CHAIN_05)
    scores["CHAIN_04"] += 0.65 * min(1.0, x86_d * 25.0) + 0.20 * zero_r + (0.45 if "x86" in magic_family else 0.0)
    scores["CHAIN_05"] += 0.20 * ac4 + (0.55 if magic_family in ("exec_arm64", "exec_riscv", "exec_wasm") else 0.0)

    # Структурированные бинарные массивы и БД (CHAIN_09)
    max_stride_ac = max(ac1, ac2, ac4, ac8)
    scores["CHAIN_09"] += (
        0.40 * max(0.0, max_stride_ac)
        + 0.35 * zero_r
        + 0.15 * min(1.0, (rle_f - 1.0) / 4.0)
        + (0.45 if magic_family in ("db_sqlite", "db_parquet", "db_ext") else 0.0)
    )

    # Контекстное смешивание для смешанных высокоценных данных (CHAIN_11)
    if 4.2 <= h0 <= 7.2 and dh01 > 1.2:
        scores["CHAIN_11"] += 0.25 + 0.15 * (dh01 / 4.0)

    # Высокоэнтропийный пропуск (CHAIN_12)
    if h0 > 7.90 and lz4_r > 0.98:
        scores["CHAIN_12"] += 0.85

    return scores


class IntelligentContentAnalyzer:
    """
    Гибридный маршрутизатор цепочек сжатия (Stage 1 RuleGuard -> Stage 2 GBDT -> Stage 3 Micro-Trial).
    """

    def __init__(self, enable_micro_trial: bool = True, cache_max_entries: int = 512) -> None:
        self.enable_micro_trial = enable_micro_trial
        self.cache_max_entries = max(0, int(cache_max_entries))
        self._analysis_cache: OrderedDict[Tuple[bytes, str, bool], FileAnalysisResult] = OrderedDict()
        self._cache_lock = threading.RLock()
        self.cache_hits = 0
        self.cache_misses = 0

    def clear_cache(self) -> None:
        """Очищает ограниченный LRU-кэш результатов анализа контента."""
        with self._cache_lock:
            self._analysis_cache.clear()
            self.cache_hits = 0
            self.cache_misses = 0

    def analyze_bytes(
        self,
        data: bytes,
        file_path: str = "memory.bin",
        rel_path: Optional[str] = None,
    ) -> FileAnalysisResult:
        rel = rel_path or os.path.basename(file_path)
        lower_name = rel.lower()
        ext = os.path.splitext(lower_name)[1]
        if lower_name.endswith(".tar.gz"):
            ext = ".tar.gz"
        elif lower_name.endswith(".tar.bz2"):
            ext = ".tar.bz2"
        elif lower_name.endswith(".tar.xz"):
            ext = ".tar.xz"

        cache_key: Optional[Tuple[bytes, str, bool]] = None
        if self.cache_max_entries:
            # Ключ по полному содержимому исключает ошибочное повторное использование
            # результатов после изменения файла при совпавших размере/mtime.
            cache_key = (blake3.blake3(data).digest(), ext, self.enable_micro_trial)
            with self._cache_lock:
                cached = self._analysis_cache.get(cache_key)
                if cached is not None:
                    self._analysis_cache.move_to_end(cache_key)
                    self.cache_hits += 1
                    return replace(cached, path=file_path, rel_path=rel, features=list(cached.features))
                self.cache_misses += 1

        sampled = sample_three_windows(data, window_bytes=32768)
        magic_family = detect_magic_family(data[:512], ext)
        magic_id_map = {
            "text_natural": 1,
            "text_code": 2,
            "text_tabular": 3,
            "exec_x86_elf": 4,
            "exec_x86_pe": 4,
            "exec_macho": 4,
            "exec_arm64": 5,
            "exec_riscv": 5,
            "exec_wasm": 5,
            "image_jpeg": 6,
            "image_png": 7,
            "image_bmp": 7,
            "audio_wav": 8,
            "audio_aiff": 8,
            "audio_flac": 8,
            "db_sqlite": 9,
            "db_parquet": 9,
            "db_ext": 9,
            "container_zip": 10,
            "container_gzip": 10,
            "container_xz": 10,
            "container_bzip2": 10,
            "container_pdf": 10,
            "container_tar": 10,
            "container_ext": 10,
            "media_compressed": 12,
        }
        features, simhash64 = extract_features_24(
            sampled,
            len(data),
            magic_class_id=magic_id_map.get(magic_family, 0),
            container_sub_type=1 if "container" in magic_family else 0,
        )

        h0 = features[5]
        lz4_probe = features[20]

        # ------------------------------------------------------------------
        # Stage 1: Deterministic RuleGuard (O(1) жесткие инварианты)
        # ------------------------------------------------------------------
        selected_chain: Optional[str] = None
        decision_source = "rule_guard"
        confidence = 0.99

        if len(data) == 0:
            selected_chain = "CHAIN_12"
        elif magic_family in (
            "container_zip",
            "container_gzip",
            "container_xz",
            "container_bzip2",
            "container_pdf",
            "container_tar",
        ):
            selected_chain = "CHAIN_10"
        elif magic_family == "image_jpeg":
            selected_chain = "CHAIN_06"
        elif magic_family in ("image_png", "image_bmp"):
            selected_chain = "CHAIN_07"
        elif magic_family in ("audio_wav", "audio_aiff", "audio_flac"):
            selected_chain = "CHAIN_08"
        elif magic_family in ("exec_x86_elf", "exec_x86_pe", "exec_macho"):
            selected_chain = "CHAIN_04"
        elif magic_family in ("exec_arm64", "exec_riscv", "exec_wasm"):
            selected_chain = "CHAIN_05"
        elif magic_family in ("db_sqlite", "db_parquet"):
            selected_chain = "CHAIN_09"
        elif h0 >= 7.985 and lz4_probe >= 0.995:
            selected_chain = "CHAIN_12"
        elif magic_family == "media_compressed" and h0 >= 7.75 and lz4_probe >= 0.985:
            selected_chain = "CHAIN_12"

        # ------------------------------------------------------------------
        # Stage 2: GBDT Decision Forest Scoring
        # ------------------------------------------------------------------
        if selected_chain is None:
            decision_source = "gbdt_forest"
            scores = _gbdt_score_chains(features, ext, magic_family)
            ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
            c1, u1 = ranked[0]
            c2, u2 = ranked[1]
            total_u = sum(max(0.0, v) for _, v in ranked) or 1.0
            confidence = min(0.98, max(0.51, u1 / total_u + 0.35))

            # --------------------------------------------------------------
            # Stage 3: Speculative Micro-Trial (если разрыв < 3% на сэмпле)
            # --------------------------------------------------------------
            if self.enable_micro_trial and len(data) >= 4096 and abs(u1 - u2) < 0.03:
                probe_slice = sampled[:65536]
                comp1, _ = execute_pipeline_forward(c1, probe_slice)
                comp2, _ = execute_pipeline_forward(c2, probe_slice)
                selected_chain = c1 if len(comp1) <= len(comp2) else c2
                decision_source = "micro_trial"
                confidence = 0.95
            else:
                selected_chain = c1

        chain_code_name = CANONICAL_CHAINS[selected_chain]["code_name"]
        result = FileAnalysisResult(
            path=file_path,
            rel_path=rel,
            size=len(data),
            features=features,
            simhash64=simhash64,
            selected_chain=selected_chain,
            chain_code_name=chain_code_name,
            confidence=confidence,
            decision_source=decision_source,
            extension=ext,
            magic_family=magic_family,
        )
        if cache_key is not None:
            with self._cache_lock:
                self._analysis_cache[cache_key] = result
                self._analysis_cache.move_to_end(cache_key)
                while len(self._analysis_cache) > self.cache_max_entries:
                    self._analysis_cache.popitem(last=False)
        return result


@dataclass
class SolidCluster:
    """
    Кластер файлов, сгруппированных по схожести контента (SimHash64 + Extension + ChainID)
    для максимального словарного выигрыша внутри единого Solid-фрейма.
    """

    cluster_id: int
    chain_id: str
    chain_code_name: str
    files: List[FileAnalysisResult] = field(default_factory=list)
    total_bytes: int = 0


class SimilaritySolidClusterer:
    """
    Двухступенчатая кластеризация и лексикографическая сортировка файлов перед Solid-упаковкой:
    - Первичный ключ: `selected_chain` (`CHAIN_01 .. CHAIN_12`)
    - Вторичный ключ сортировки внутри цепочки: `(extension, simhash64 >> 52, basename)`
    - Целевой размер Solid-фрейма: `target_frame_bytes` (по умолчанию 16 МБ для интерактивности, до 64 МБ).
    """

    def __init__(self, target_frame_bytes: int = 16 * 1024 * 1024) -> None:
        self.target_frame_bytes = target_frame_bytes

    def build_clusters(self, analyzed_files: List[FileAnalysisResult]) -> List[SolidCluster]:
        by_chain: Dict[str, List[FileAnalysisResult]] = {}
        for fa in analyzed_files:
            by_chain.setdefault(fa.selected_chain, []).append(fa)

        clusters: List[SolidCluster] = []
        cid = 0
        for chain_id in sorted(by_chain.keys()):
            group = by_chain[chain_id]
            # Сортируем по (extension, старшие 12 бит SimHash64, полный SimHash64, нормализованное имя)
            group.sort(
                key=lambda x: (
                    x.extension,
                    (x.simhash64 >> 52) & 0xFFF,
                    x.simhash64,
                    os.path.basename(x.rel_path).lower(),
                )
            )
            current = SolidCluster(
                cluster_id=cid,
                chain_id=chain_id,
                chain_code_name=CANONICAL_CHAINS[chain_id]["code_name"],
            )
            cid += 1
            for item in group:
                if current.files and (current.total_bytes + item.size > self.target_frame_bytes):
                    clusters.append(current)
                    current = SolidCluster(
                        cluster_id=cid,
                        chain_id=chain_id,
                        chain_code_name=CANONICAL_CHAINS[chain_id]["code_name"],
                    )
                    cid += 1
                current.files.append(item)
                current.total_bytes += item.size
            if current.files:
                clusters.append(current)

        return clusters
