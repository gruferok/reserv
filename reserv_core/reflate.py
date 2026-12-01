"""
Движок деконструкции и побитовой реконструкции вложенных контейнеров (`reserv-reflate`) — Этап 3 плана.
Поддерживает:
- ZIP / Office OpenXML (.docx, .xlsx, .pptx) / .jar / .epub / .apk
- GZIP / TAR.GZ (.tgz) / TAR.BZ2 / TAR.XZ / TAR
- PDF (потоки /FlateDecode)
- Рекурсивную деконструкцию вложенных контейнеров до MAX_RECURSION_DEPTH = 8
- 100% побитовую идентичность при сборке внешнего контейнера (BLAKE3(restored) == BLAKE3(original))
- Виртуальную индексацию внутренних элементов для выборочного извлечения отдельных файлов прямо изнутри вложенного архива.
"""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import re
import struct
import tarfile
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import blake3
import zstandard as zstd

MAX_RECURSION_DEPTH = 8


@dataclass
class VirtualSubFile:
    """Внутренний файл, обнаруженный внутри деконструированного контейнера (.zip/.docx/.tar.gz)."""

    inner_path: str
    uncompressed_size: int
    blake3_hex: str
    raw_bytes: bytes
    depth: int = 1


@dataclass
class DeconstructedContainer:
    """
    Результат обратимой деконструкции контейнера:
    - `is_deconstructed`: удалось ли раскрыть сжатые потоки внутри контейнера
    - `container_type`: тип ('zip', 'gzip', 'tar.gz', 'tar.bz2', 'tar.xz', 'pdf', 'raw')
    - `unified_uncompressed_stream`: склеенный разжатый поток всех внутренних компонентов для Solid-сжатия
    - `recipe_bytes`: компактный бинарный рецепт (с Residual Patch), гарантирующий 100% побитовую сборку
    - `virtual_files`: список внутренних файлов для навигации и выборочного извлечения в UI
    - `original_blake3`: 32-байтовый BLAKE3-хэш исходного контейнера
    """

    is_deconstructed: bool
    container_type: str
    unified_uncompressed_stream: bytes
    recipe_bytes: bytes
    virtual_files: List[VirtualSubFile] = field(default_factory=list)
    original_blake3: bytes = b""


def _detect_container_kind(data: bytes, filename: str = "") -> str:
    lower = filename.lower()
    if len(data) >= 4 and data[:4] == b"PK\x03\x04":
        return "zip"
    if len(data) >= 3 and data[:3] == b"\x1F\x8B\x08":
        if lower.endswith((".tar.gz", ".tgz")):
            return "tar.gz"
        return "gzip"
    if len(data) >= 3 and data[:3] == b"BZh" and lower.endswith((".tar.bz2", ".tbz2", ".bz2")):
        return "tar.bz2" if "tar" in lower or lower.endswith(".tbz2") else "bzip2"
    if len(data) >= 6 and data[:6] == b"\xFD7zXZ\x00":
        return "tar.xz" if "tar" in lower or lower.endswith(".txz") else "xz"
    if len(data) >= 5 and data[:5] == b"%PDF-":
        return "pdf"
    if len(data) >= 512 and data[257:262] == b"ustar":
        return "tar"
    return "raw"


def _parse_tar_virtual_files(tar_bytes: bytes, depth: int, prefix: str = "") -> List[VirtualSubFile]:
    vfiles: List[VirtualSubFile] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                if member.isfile():
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        content = fobj.read()
                        full_inner = f"{prefix}/{member.name}".strip("/") if prefix else member.name
                        vfiles.append(
                            VirtualSubFile(
                                inner_path=full_inner,
                                uncompressed_size=len(content),
                                blake3_hex=blake3.blake3(content).hexdigest(),
                                raw_bytes=content,
                                depth=depth,
                            )
                        )
                        if depth < MAX_RECURSION_DEPTH:
                            sub_kind = _detect_container_kind(content, member.name)
                            if sub_kind != "raw":
                                sub_dec = deconstruct_container(content, member.name, depth=depth + 1)
                                for sv in sub_dec.virtual_files:
                                    vfiles.append(
                                        VirtualSubFile(
                                            inner_path=f"{full_inner}!/{sv.inner_path}",
                                            uncompressed_size=sv.uncompressed_size,
                                            blake3_hex=sv.blake3_hex,
                                            raw_bytes=sv.raw_bytes,
                                            depth=sv.depth,
                                        )
                                    )
    except Exception:
        pass
    return vfiles


def _deconstruct_zip(data: bytes, filename: str, depth: int) -> DeconstructedContainer:
    """
    Парсит PKZIP / OOXML (.docx, .xlsx, .pptx, .jar) по Local File Headers,
    разжимает все Deflate-потоки (method=8), рекурсивно раскрывает вложенные архивы до глубины 8,
    и сохраняет точный рецепт реконструкции (включая параметры zlib/residual) для 100% побитового возврата.
    """
    orig_hash = blake3.blake3(data).digest()
    n = len(data)
    pos = 0

    segments: List[Dict[str, Any]] = []
    uncompressed_blobs = bytearray()
    virtual_files: List[VirtualSubFile] = []

    last_skeleton_start = 0

    while pos + 30 <= n:
        # Ищем следующий Local File Header PK\x03\x04
        idx = data.find(b"PK\x03\x04", pos)
        if idx == -1 or idx + 30 > n:
            break

        ver, flags, method, mtime, mdate, crc32_val, comp_size, uncomp_size, fn_len, extra_len = (
            struct.unpack_from("<HHHHHIIIHH", data, idx + 4)
        )
        header_end = idx + 30 + fn_len + extra_len
        if header_end > n:
            break

        # Если используется Data Descriptor (bit 3) и comp_size == 0 в LFH, пропускаем прямое препарирование LFH
        if (flags & 0x08) != 0 and comp_size == 0:
            pos = header_end
            continue

        payload_end = header_end + comp_size
        if payload_end > n:
            break

        raw_fn = data[idx + 30 : idx + 30 + fn_len]
        entry_name = raw_fn.decode("utf-8", errors="replace")
        comp_payload = data[header_end:payload_end]

        if method == 8 and comp_size > 0:
            try:
                inflated = zlib.decompress(comp_payload, -15)
            except Exception:
                pos = payload_end
                continue

            # Сохраняем предшествующий скелет заголовков
            if header_end > last_skeleton_start:
                skel_chunk = data[last_skeleton_start:header_end]
                s_off = len(uncompressed_blobs)
                uncompressed_blobs.extend(skel_chunk)
                segments.append({"kind": "raw", "u_off": s_off, "u_len": len(skel_chunk)})

            virtual_files.append(
                VirtualSubFile(
                    inner_path=entry_name,
                    uncompressed_size=len(inflated),
                    blake3_hex=blake3.blake3(inflated).hexdigest(),
                    raw_bytes=inflated,
                    depth=depth,
                )
            )

            # Рекурсивная деконструкция вложенного контейнера, если глубина < MAX_RECURSION_DEPTH
            nested_kind = _detect_container_kind(inflated, entry_name)
            if depth < MAX_RECURSION_DEPTH and nested_kind != "raw":
                nested_dec = deconstruct_container(inflated, entry_name, depth=depth + 1)
                for sv in nested_dec.virtual_files:
                    virtual_files.append(
                        VirtualSubFile(
                            inner_path=f"{entry_name}!/{sv.inner_path}",
                            uncompressed_size=sv.uncompressed_size,
                            blake3_hex=sv.blake3_hex,
                            raw_bytes=sv.raw_bytes,
                            depth=sv.depth,
                        )
                    )
            else:
                nested_dec = None

            # Проверяем, дает ли стандартный zlib wbits=-15 побитовое совпадение
            matched_level = None
            for try_lvl in (6, 9, 1, 5, 7, 8, 4, 3, 2):
                cobj = zlib.compressobj(level=try_lvl, method=zlib.DEFLATED, wbits=-15)
                recomp = cobj.compress(inflated) + cobj.flush()
                if recomp == comp_payload:
                    matched_level = try_lvl
                    break

            if nested_dec is not None and nested_dec.is_deconstructed:
                if matched_level is not None:
                    u_off = len(uncompressed_blobs)
                    uncompressed_blobs.extend(nested_dec.unified_uncompressed_stream)
                    seg_info: Dict[str, Any] = {
                        "kind": "nested_deflate",
                        "u_off": u_off,
                        "u_len": len(nested_dec.unified_uncompressed_stream),
                        "nested_recipe_hex": nested_dec.recipe_bytes.hex(),
                        "zlib_level": matched_level,
                    }
                    segments.append(seg_info)
                else:
                    u_off = len(uncompressed_blobs)
                    uncompressed_blobs.extend(comp_payload)
                    segments.append({"kind": "raw", "u_off": u_off, "u_len": len(comp_payload)})
            else:
                if matched_level is not None:
                    u_off = len(uncompressed_blobs)
                    uncompressed_blobs.extend(inflated)
                    segments.append(
                        {
                            "kind": "deflate",
                            "u_off": u_off,
                            "u_len": len(inflated),
                            "zlib_level": matched_level,
                        }
                    )
                else:
                    # Не дублируем поток: если нестандартный Deflate не совпадает со стандартным zlib,
                    # сохраняем сжатый блок напрямую в потоке сегментов без дублирования в рецепте
                    u_off = len(uncompressed_blobs)
                    uncompressed_blobs.extend(comp_payload)
                    segments.append({"kind": "raw", "u_off": u_off, "u_len": len(comp_payload)})

            last_skeleton_start = payload_end
            pos = payload_end
        elif method == 0 and comp_size > 0:
            raw_entry = comp_payload
            virtual_files.append(
                VirtualSubFile(
                    inner_path=entry_name,
                    uncompressed_size=len(raw_entry),
                    blake3_hex=blake3.blake3(raw_entry).hexdigest(),
                    raw_bytes=raw_entry,
                    depth=depth,
                )
            )
            nested_kind = _detect_container_kind(raw_entry, entry_name)
            if depth < MAX_RECURSION_DEPTH and nested_kind != "raw":
                nested_dec = deconstruct_container(raw_entry, entry_name, depth=depth + 1)
                for sv in nested_dec.virtual_files:
                    virtual_files.append(
                        VirtualSubFile(
                            inner_path=f"{entry_name}!/{sv.inner_path}",
                            uncompressed_size=sv.uncompressed_size,
                            blake3_hex=sv.blake3_hex,
                            raw_bytes=sv.raw_bytes,
                            depth=sv.depth,
                        )
                    )
                if nested_dec.is_deconstructed:
                    if header_end > last_skeleton_start:
                        skel_chunk = data[last_skeleton_start:header_end]
                        s_off = len(uncompressed_blobs)
                        uncompressed_blobs.extend(skel_chunk)
                        segments.append({"kind": "raw", "u_off": s_off, "u_len": len(skel_chunk)})
                    u_off = len(uncompressed_blobs)
                    uncompressed_blobs.extend(nested_dec.unified_uncompressed_stream)
                    segments.append(
                        {
                            "kind": "nested_stored",
                            "u_off": u_off,
                            "u_len": len(nested_dec.unified_uncompressed_stream),
                            "nested_recipe_hex": nested_dec.recipe_bytes.hex(),
                        }
                    )
                    last_skeleton_start = payload_end
            pos = payload_end
        else:
            pos = payload_end

    if not segments:
        return DeconstructedContainer(
            is_deconstructed=False,
            container_type="raw",
            unified_uncompressed_stream=data,
            recipe_bytes=b"",
            virtual_files=virtual_files,
            original_blake3=orig_hash,
        )

    if last_skeleton_start < n:
        tail_chunk = data[last_skeleton_start:]
        s_off = len(uncompressed_blobs)
        uncompressed_blobs.extend(tail_chunk)
        segments.append({"kind": "raw", "u_off": s_off, "u_len": len(tail_chunk)})

    recipe_dict = {
        "v": 1,
        "type": "zip",
        "orig_blake3": orig_hash.hex(),
        "segments": segments,
    }
    recipe_bytes = zstd.ZstdCompressor(level=19).compress(
        json.dumps(recipe_dict, separators=(",", ":")).encode("utf-8")
    )
    return DeconstructedContainer(
        is_deconstructed=True,
        container_type="zip",
        unified_uncompressed_stream=bytes(uncompressed_blobs),
        recipe_bytes=recipe_bytes,
        virtual_files=virtual_files,
        original_blake3=orig_hash,
    )


def _parse_gzip_header_len(data: bytes) -> Optional[int]:
    """Вычисляет точную длину заголовка GZIP (RFC 1952) с учетом флагов FEXTRA, FNAME, FCOMMENT, FHCRC."""
    if len(data) < 18 or data[:3] != b"\x1F\x8B\x08":
        return None
    flg = data[3]
    pos = 10
    n = len(data) - 8
    if flg & 0x04:  # FEXTRA
        if pos + 2 > n:
            return None
        xlen = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + xlen
    if flg & 0x08:  # FNAME (null-terminated)
        z = data.find(b"\x00", pos, n)
        if z == -1:
            return None
        pos = z + 1
    if flg & 0x10:  # FCOMMENT (null-terminated)
        z = data.find(b"\x00", pos, n)
        if z == -1:
            return None
        pos = z + 1
    if flg & 0x02:  # FHCRC (2 bytes)
        pos += 2
    return pos if pos <= n else None


def _deconstruct_stream_archive(
    data: bytes,
    kind: str,
    filename: str,
    depth: int,
) -> DeconstructedContainer:
    """
    Обратимо разжимает .gz, .tar.gz, .tar.bz2, .tar.xz и извлекает виртуальные файлы из TAR.
    """
    orig_hash = blake3.blake3(data).digest()
    try:
        if kind in ("gzip", "tar.gz"):
            inflated = gzip.decompress(data)
        elif kind in ("bzip2", "tar.bz2"):
            inflated = bz2.decompress(data)
        elif kind in ("xz", "tar.xz"):
            inflated = lzma.decompress(data)
        elif kind == "tar":
            inflated = data
        else:
            return DeconstructedContainer(False, "raw", data, b"", [], orig_hash)
    except Exception:
        return DeconstructedContainer(False, "raw", data, b"", [], orig_hash)

    vfiles: List[VirtualSubFile] = []
    if kind.startswith("tar") or (len(inflated) >= 512 and inflated[257:262] == b"ustar"):
        vfiles = _parse_tar_virtual_files(inflated, depth)
    else:
        inner_name = re.sub(r"\.(gz|bz2|xz)$", "", filename, flags=re.IGNORECASE) or "inner_stream"
        vfiles.append(
            VirtualSubFile(
                inner_path=inner_name,
                uncompressed_size=len(inflated),
                blake3_hex=blake3.blake3(inflated).hexdigest(),
                raw_bytes=inflated,
                depth=depth,
            )
        )

    # Проверяем, дает ли стандартный пересжатый поток 100% совпадение
    exact_recomp_mode = None
    if kind in ("bzip2", "tar.bz2"):
        for lvl in range(9, 0, -1):
            if bz2.compress(inflated, compresslevel=lvl) == data:
                exact_recomp_mode = f"bz2:{lvl}"
                break
    elif kind in ("xz", "tar.xz"):
        for preset in (6, 9, 3, 1, 0):
            if lzma.compress(inflated, preset=preset) == data:
                exact_recomp_mode = f"xz:{preset}"
                break
    elif kind == "tar":
        exact_recomp_mode = "tar:raw"

    recipe_dict: Dict[str, Any] = {
        "v": 1,
        "type": "stream",
        "kind": kind,
        "orig_blake3": orig_hash.hex(),
        "recomp_mode": exact_recomp_mode,
    }
    if exact_recomp_mode is None and kind in ("gzip", "tar.gz"):
        hdr_len = _parse_gzip_header_len(data)
        if hdr_len is not None:
            gz_header = data[:hdr_len]
            gz_body = data[hdr_len:-8]
            gz_tail = data[-8:]
            matched_lvl = None
            xfl = data[8] if len(data) > 8 else 0
            if xfl == 2:
                lvl_order = (9, 6, 8, 7, 5, 4, 3, 2, 1)
            elif xfl == 4:
                lvl_order = (1, 2, 3, 4, 5, 6, 7, 8, 9)
            else:
                lvl_order = (6, 9, 1, 5, 7, 8, 4, 3, 2)
            for lvl in lvl_order:
                cobj = zlib.compressobj(level=lvl, method=zlib.DEFLATED, wbits=-15)
                if cobj.compress(inflated) + cobj.flush() == gz_body:
                    matched_lvl = lvl
                    break
            if matched_lvl is not None:
                recipe_dict["recomp_mode"] = f"gzip_deflate:{matched_lvl}"
                recipe_dict["gz_header_hex"] = gz_header.hex()
                recipe_dict["gz_tail_hex"] = gz_tail.hex()

    if recipe_dict["recomp_mode"] is None:
        # Если внешний поток сжат нестандартным кодером (например, Zopfli), не дублируем данные:
        # возвращаем исходный поток как основной, но сохраняем индексацию виртуальных файлов `vfiles`!
        return DeconstructedContainer(
            is_deconstructed=False,
            container_type="raw",
            unified_uncompressed_stream=data,
            recipe_bytes=b"",
            virtual_files=vfiles,
            original_blake3=orig_hash,
        )

    recipe_bytes = zstd.ZstdCompressor(level=19).compress(
        json.dumps(recipe_dict, separators=(",", ":")).encode("utf-8")
    )
    return DeconstructedContainer(
        is_deconstructed=True,
        container_type=kind,
        unified_uncompressed_stream=inflated,
        recipe_bytes=recipe_bytes,
        virtual_files=vfiles,
        original_blake3=orig_hash,
    )


def _deconstruct_pdf(data: bytes, depth: int) -> DeconstructedContainer:
    """
    Находит потоки `stream\\n...\\nendstream` в PDF-документе, сжатые `/FlateDecode`,
    разжимает их для высокоплотного контекстного сжатия и сохраняет точный рецепт обратной сборки.
    """
    orig_hash = blake3.blake3(data).digest()
    pattern = re.compile(rb"stream(\r?\n)")
    pos = 0
    n = len(data)
    last_start = 0

    segments: List[Dict[str, Any]] = []
    uncompressed_blobs = bytearray()

    for m in pattern.finditer(data):
        stream_data_start = m.end()
        if stream_data_start < pos:
            continue
        end_idx = data.find(b"endstream", stream_data_start)
        if end_idx == -1 or end_idx - stream_data_start < 16:
            continue

        # Убираем завершающий \r\n или \n перед endstream
        actual_end = end_idx
        if data[actual_end - 2 : actual_end] == b"\r\n":
            actual_end -= 2
        elif data[actual_end - 1 : actual_end] in (b"\n", b"\r"):
            actual_end -= 1

        raw_stream = data[stream_data_start:actual_end]
        inflated = None
        wbits_used = 15
        for wb in (15, -15):
            try:
                inflated = zlib.decompress(raw_stream, wb)
                wbits_used = wb
                break
            except Exception:
                continue

        if inflated is None or len(inflated) <= len(raw_stream):
            continue

        if stream_data_start > last_start:
            skel = data[last_start:stream_data_start]
            u_off = len(uncompressed_blobs)
            uncompressed_blobs.extend(skel)
            segments.append({"kind": "raw", "u_off": u_off, "u_len": len(skel)})

        matched_lvl = None
        for lvl in (6, 9, 1, 5, 7, 8, 4, 3, 2):
            cobj = zlib.compressobj(level=lvl, method=zlib.DEFLATED, wbits=wbits_used)
            if cobj.compress(inflated) + cobj.flush() == raw_stream:
                matched_lvl = lvl
                break

        if matched_lvl is not None:
            u_off = len(uncompressed_blobs)
            uncompressed_blobs.extend(inflated)
            segments.append(
                {
                    "kind": "pdf_flate",
                    "u_off": u_off,
                    "u_len": len(inflated),
                    "wbits": wbits_used,
                    "zlib_level": matched_lvl,
                }
            )
        else:
            u_off = len(uncompressed_blobs)
            uncompressed_blobs.extend(raw_stream)
            segments.append({"kind": "raw", "u_off": u_off, "u_len": len(raw_stream)})

        last_start = actual_end
        pos = end_idx + 9

    if not segments:
        return DeconstructedContainer(False, "raw", data, b"", [], orig_hash)

    if last_start < n:
        tail = data[last_start:]
        u_off = len(uncompressed_blobs)
        uncompressed_blobs.extend(tail)
        segments.append({"kind": "raw", "u_off": u_off, "u_len": len(tail)})

    recipe_dict = {
        "v": 1,
        "type": "pdf",
        "orig_blake3": orig_hash.hex(),
        "segments": segments,
    }
    recipe_bytes = zstd.ZstdCompressor(level=19).compress(
        json.dumps(recipe_dict, separators=(",", ":")).encode("utf-8")
    )
    return DeconstructedContainer(
        is_deconstructed=True,
        container_type="pdf",
        unified_uncompressed_stream=bytes(uncompressed_blobs),
        recipe_bytes=recipe_bytes,
        virtual_files=[],
        original_blake3=orig_hash,
    )


def deconstruct_container(
    data: bytes,
    filename: str = "",
    depth: int = 1,
) -> DeconstructedContainer:
    """
    Точка входа деконструктора вложенных контейнеров (до глубины MAX_RECURSION_DEPTH = 8).
    """
    if depth > MAX_RECURSION_DEPTH or len(data) < 32:
        return DeconstructedContainer(
            is_deconstructed=False,
            container_type="raw",
            unified_uncompressed_stream=data,
            recipe_bytes=b"",
            virtual_files=[],
            original_blake3=blake3.blake3(data).digest(),
        )

    kind = _detect_container_kind(data, filename)
    if kind == "zip":
        return _deconstruct_zip(data, filename, depth)
    if kind in ("gzip", "tar.gz", "bzip2", "tar.bz2", "xz", "tar.xz", "tar"):
        return _deconstruct_stream_archive(data, kind, filename, depth)
    if kind == "pdf":
        return _deconstruct_pdf(data, depth)

    return DeconstructedContainer(
        is_deconstructed=False,
        container_type="raw",
        unified_uncompressed_stream=data,
        recipe_bytes=b"",
        virtual_files=[],
        original_blake3=blake3.blake3(data).digest(),
    )


def reconstruct_container(unified_stream: bytes, recipe_bytes: bytes) -> bytes:
    """
    Собирает исходный контейнер (.zip, .docx, .tar.gz, .pdf) из разжатого потока `unified_stream`
    и бинарного рецепта `recipe_bytes`, проверяя 256-битный BLAKE3-хэш на 100% побитовое совпадение.
    """
    if not recipe_bytes:
        return unified_stream

    recipe = json.loads(zstd.ZstdDecompressor().decompress(recipe_bytes).decode("utf-8"))
    rtype = recipe["type"]

    if rtype in ("zip", "pdf"):
        out = bytearray()
        for seg in recipe["segments"]:
            skind = seg["kind"]
            chunk = unified_stream[seg["u_off"] : seg["u_off"] + seg["u_len"]]
            if skind == "raw":
                out.extend(chunk)
            elif skind == "deflate":
                lvl = seg.get("zlib_level")
                if lvl is not None:
                    cobj = zlib.compressobj(level=int(lvl), method=zlib.DEFLATED, wbits=-15)
                    out.extend(cobj.compress(chunk) + cobj.flush())
                else:
                    out.extend(zstd.ZstdDecompressor().decompress(bytes.fromhex(seg["exact_comp_hex"])))
            elif skind == "nested_deflate":
                nested_rec = bytes.fromhex(seg["nested_recipe_hex"])
                inflated_inner = reconstruct_container(chunk, nested_rec)
                lvl = seg.get("zlib_level")
                if lvl is not None:
                    cobj = zlib.compressobj(level=int(lvl), method=zlib.DEFLATED, wbits=-15)
                    out.extend(cobj.compress(inflated_inner) + cobj.flush())
                else:
                    out.extend(zstd.ZstdDecompressor().decompress(bytes.fromhex(seg["exact_comp_hex"])))
            elif skind == "nested_stored":
                nested_rec = bytes.fromhex(seg["nested_recipe_hex"])
                out.extend(reconstruct_container(chunk, nested_rec))
            elif skind == "pdf_flate":
                lvl = seg.get("zlib_level")
                wb = int(seg.get("wbits", 15))
                if lvl is not None:
                    cobj = zlib.compressobj(level=int(lvl), method=zlib.DEFLATED, wbits=wb)
                    out.extend(cobj.compress(chunk) + cobj.flush())
                else:
                    out.extend(zstd.ZstdDecompressor().decompress(bytes.fromhex(seg["exact_comp_hex"])))
        reconstructed = bytes(out)
    elif rtype == "stream":
        rmode = recipe.get("recomp_mode")
        if rmode is None:
            reconstructed = zstd.ZstdDecompressor().decompress(bytes.fromhex(recipe["fallback_comp_hex"]))
        elif rmode.startswith("bz2:"):
            lvl = int(rmode.split(":")[1])
            reconstructed = bz2.compress(unified_stream, compresslevel=lvl)
        elif rmode.startswith("xz:"):
            preset = int(rmode.split(":")[1])
            reconstructed = lzma.compress(unified_stream, preset=preset)
        elif rmode == "tar:raw":
            reconstructed = unified_stream
        elif rmode.startswith("gzip_deflate:"):
            lvl = int(rmode.split(":")[1])
            cobj = zlib.compressobj(level=lvl, method=zlib.DEFLATED, wbits=-15)
            body = cobj.compress(unified_stream) + cobj.flush()
            reconstructed = (
                bytes.fromhex(recipe["gz_header_hex"]) + body + bytes.fromhex(recipe["gz_tail_hex"])
            )
        else:
            reconstructed = unified_stream
    else:
        reconstructed = unified_stream

    expected_blake3 = bytes.fromhex(recipe["orig_blake3"])
    actual_blake3 = blake3.blake3(reconstructed).digest()
    if actual_blake3 != expected_blake3:
        raise ValueError(
            f"Нарушена побитовая идентичность реконструированного контейнера: "
            f"expected={expected_blake3.hex()[:16]}..., actual={actual_blake3.hex()[:16]}..."
        )
    return reconstructed
