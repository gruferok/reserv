"""
Доменно-специфичные обратимые препроцессоры (`reserv-prefilters`) — Этап 2.1 и 2.2 плана.
Каждое преобразование строго биективно (100% Bit-Exact):
  inverse(forward(data)[0], forward(data)[1]) == data
"""

from __future__ import annotations

import json
import re
import struct
import zlib
from collections import Counter
from typing import Dict, List, Tuple

import lzma
import zstandard as zstd

from reserv_core.native_bridge import (
    arm64_bl_forward,
    arm64_bl_inverse,
    bcj_x86_forward,
    bcj_x86_inverse,
    byte_shuffle_forward,
    byte_shuffle_inverse,
    delta_forward,
    delta_inverse,
    mid_side_pcm16_forward,
    mid_side_pcm16_inverse,
    riscv_jal_forward,
    riscv_jal_inverse,
    ycgco_r_forward,
    ycgco_r_inverse,
)


# ============================================================================
# 1. Utf8Compact: обратимое уплотнение 2-байтовых UTF-8 (Кириллица 0xD0..0xD1)
# ============================================================================
def utf8_compact_forward(data: bytes) -> Tuple[bytes, bytes]:
    if len(data) < 4:
        return data, b"\x00"
    out = bytearray()
    i = 0
    n = len(data)
    ESCAPE = 0xFE
    while i < n:
        b = data[i]
        if b == 0xD0 and i + 1 < n and 0x80 <= data[i + 1] <= 0xBF:
            # Map 0xD0 0x80..0xBF -> 0x80..0xBF
            out.append(data[i + 1])
            i += 2
        elif b == 0xD1 and i + 1 < n and 0x80 <= data[i + 1] <= 0xBF:
            # Map 0xD1 0x80..0xBF -> 0xC0..0xFD (if <= 0xBD)
            if data[i + 1] <= 0xBD:
                out.append(data[i + 1] + 0x40)
                i += 2
            else:
                out.append(ESCAPE)
                out.append(b)
                i += 1
        elif b >= 0x80:
            out.append(ESCAPE)
            out.append(b)
            i += 1
        else:
            out.append(b)
            i += 1
    if len(out) >= len(data):
        return data, b"\x00"
    return bytes(out), b"\x01"


def utf8_compact_inverse(data: bytes, aux: bytes) -> bytes:
    if not aux or aux == b"\x00":
        return data
    out = bytearray()
    i = 0
    n = len(data)
    ESCAPE = 0xFE
    while i < n:
        b = data[i]
        if b == ESCAPE and i + 1 < n:
            out.append(data[i + 1])
            i += 2
        elif 0x80 <= b <= 0xBF:
            out.append(0xD0)
            out.append(b)
            i += 1
        elif 0xC0 <= b <= 0xFD:
            out.append(0xD1)
            out.append(b - 0x40)
            i += 1
        else:
            out.append(b)
            i += 1
    return bytes(out)


# ============================================================================
# 2. WordReplacingTransform (WRT): динамическая словарная замена частых лексем
# ============================================================================
_WORD_RE = re.compile(rb"[A-Za-z_]{4,24}")


def wrt_forward(data: bytes) -> Tuple[bytes, bytes]:
    if len(data) < 128:
        return data, b""
    counts = Counter(m.group(0) for m in _WORD_RE.finditer(data))
    # Отбираем до 120 самых выгодных лексем по экономии байт: (len(w) - 2) * freq > len(w) + 6
    candidates = [
        (w, freq)
        for w, freq in counts.items()
        if freq >= 3 and (len(w) - 2) * freq > len(w) + 8
    ]
    candidates.sort(key=lambda x: (len(x[0]) - 2) * x[1], reverse=True)
    top_words = [w for w, _ in candidates[:120]]
    if not top_words:
        return data, b""

    word_to_idx: Dict[bytes, int] = {w: idx for idx, w in enumerate(top_words)}
    # Escape existing 0xFF bytes as 0xFF 0xFF, and encode dictionary word i as 0xFF <idx:0..119>
    escaped = data.replace(b"\xFF", b"\xFF\xFF")

    def _repl(match: re.Match) -> bytes:
        w = match.group(0)
        idx = word_to_idx.get(w)
        if idx is not None:
            return bytes([0xFF, idx])
        return w

    transformed = _WORD_RE.sub(_repl, escaped)
    dict_blob = b"\n".join(top_words)
    if len(transformed) + len(dict_blob) + 4 >= len(data):
        return data, b""
    return transformed, dict_blob


def wrt_inverse(data: bytes, aux: bytes) -> bytes:
    if not aux:
        return data
    top_words = aux.split(b"\n")
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 0xFF and i + 1 < n:
            nxt = data[i + 1]
            if nxt == 0xFF:
                out.append(0xFF)
            elif nxt < len(top_words):
                out.extend(top_words[nxt])
            else:
                out.append(b)
                out.append(nxt)
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


# ============================================================================
# 3. ColumnarSplit: обратимая колоночная транспозиция CSV/TSV/NDJSON/Log
# ============================================================================
def columnar_split_forward(data: bytes) -> Tuple[bytes, bytes]:
    if len(data) < 128 or b"\x00" in data:
        return data, b""
    lines = data.splitlines(keepends=True)
    if len(lines) < 4:
        return data, b""

    # Проверяем разделитель (',' | '\t' | ';' | '|')
    best_delim = None
    expected_delim_count = 0
    for cand in (b",", b"\t", b";", b"|"):
        counts = [ln.count(cand) for ln in lines[: min(32, len(lines))] if ln.strip()]
        if counts and counts[0] >= 2 and len(set(counts)) == 1:
            best_delim = cand
            expected_delim_count = counts[0]
            break

    if best_delim is None:
        # Проверим NDJSON (строки начинающиеся с '{' и заканчивающиеся '}')
        if all(ln.strip().startswith(b"{") and ln.strip().endswith(b"}") for ln in lines[:8] if ln.strip()):
            try:
                keys_order: List[str] = []
                parsed_rows = []
                for ln in lines:
                    obj = json.loads(ln.decode("utf-8"))
                    if (
                        not isinstance(obj, dict)
                        or not obj
                        or json.dumps(obj, separators=(",", ":")).encode("utf-8") + b"\n" != ln
                    ):
                        return data, b""
                    if not keys_order:
                        keys_order = list(obj.keys())
                    elif list(obj.keys()) != keys_order:
                        return data, b""
                    parsed_rows.append([json.dumps(obj[k], separators=(",", ":")).encode("utf-8") for k in keys_order])
                if not keys_order or len(parsed_rows) < 2:
                    return data, b""
                num_cols = len(keys_order)
                col_streams = [b"\x00".join(row[c] for row in parsed_rows) for c in range(num_cols)]
                packed_cols = b"\x01".join(col_streams)
                meta = json.dumps({"mode": "ndjson", "keys": keys_order, "rows": len(parsed_rows)}).encode("utf-8")
                return packed_cols, meta
            except Exception:
                return data, b""
        return data, b""

    num_fields = expected_delim_count + 1
    columns: List[List[bytes]] = [[] for _ in range(num_fields)]
    line_codes = bytearray()  # 0=\n, 1=\r\n, 2="", 3=raw fallback
    raw_fallback_rows: List[bytes] = []
    regular_count = 0

    for ln in lines:
        if ln.endswith(b"\r\n"):
            body, ecode = ln[:-2], 1
        elif ln.endswith(b"\n"):
            body, ecode = ln[:-1], 0
        else:
            body, ecode = ln, 2

        parts = body.split(best_delim)
        if len(parts) == num_fields and all(b"\x00" not in p for p in parts):
            line_codes.append(ecode)
            regular_count += 1
            for c_idx, part in enumerate(parts):
                columns[c_idx].append(part)
        else:
            line_codes.append(3)
            raw_fallback_rows.append(ln)

    if regular_count < 2:
        return data, b""

    col_blobs = [b"\x00".join(col) for col in columns]
    packed_payload = b"".join(col_blobs) + b"".join(raw_fallback_rows)
    header = struct.pack(
        "<4sBIIII",
        b"CS01",
        best_delim[0],
        num_fields,
        len(lines),
        regular_count,
        len(raw_fallback_rows),
    )
    lengths_blob = struct.pack(
        f"<{num_fields}I{len(raw_fallback_rows)}I",
        *(len(b) for b in col_blobs),
        *(len(r) for r in raw_fallback_rows),
    )
    aux_meta = b"CS01" + zstd.ZstdCompressor(level=19).compress(
        header + lengths_blob + bytes(line_codes)
    )
    return packed_payload, aux_meta


def columnar_split_inverse(data: bytes, aux: bytes) -> bytes:
    if not aux:
        return data
    if aux.startswith(b"CS01"):
        raw_meta = zstd.ZstdDecompressor().decompress(aux[4:])
        magic, delim_b, num_fields, num_lines, reg_count, raw_count = struct.unpack_from("<4sBIIII", raw_meta, 0)
        if magic != b"CS01":
            raise ValueError("Поврежден заголовок ColumnarSplit CS01")
        offset = 21
        col_lens = struct.unpack_from(f"<{num_fields}I", raw_meta, offset)
        offset += 4 * num_fields
        raw_lens = struct.unpack_from(f"<{raw_count}I", raw_meta, offset) if raw_count else ()
        offset += 4 * raw_count
        line_codes = raw_meta[offset : offset + num_lines]

        delim = bytes([delim_b])
        pos = 0
        cols: List[List[bytes]] = []
        for clen in col_lens:
            blob = data[pos : pos + clen]
            pos += clen
            cols.append(blob.split(b"\x00") if reg_count > 0 else [])

        raw_rows: List[bytes] = []
        for rlen in raw_lens:
            raw_rows.append(data[pos : pos + rlen])
            pos += rlen

        endings = (b"\n", b"\r\n", b"")
        out = bytearray()
        reg_idx = 0
        raw_idx = 0
        for code in line_codes:
            if code != 3:
                out.extend(delim.join(cols[c][reg_idx] for c in range(num_fields)))
                out.extend(endings[code])
                reg_idx += 1
            else:
                out.extend(raw_rows[raw_idx])
                raw_idx += 1
        return bytes(out)

    meta = json.loads(aux.decode("utf-8"))
    mode = meta.get("mode")
    if mode == "ndjson":
        keys = meta["keys"]
        num_rows = meta["rows"]
        col_streams = [s.split(b"\x00") for s in data.split(b"\x01")]
        out_lines = []
        for r in range(num_rows):
            pairs = [f'"{k}":{col_streams[c][r].decode("utf-8")}' for c, k in enumerate(keys)]
            out_lines.append(("{" + ",".join(pairs) + "}\n").encode("utf-8"))
        return b"".join(out_lines)

    delim = meta["delim"].encode("latin1")
    num_fields = meta["num_fields"]
    flags = meta["flags"]
    payload_obj = json.loads(data.decode("utf-8"))
    cols = [
        (c.encode("latin1").split(b"\x00") if c != "" or any(f == 0 for f in flags) else [])
        for c in payload_obj["cols"]
    ]
    endings = [e.encode("latin1") for e in payload_obj["endings"]]
    raw_rows = [r.encode("latin1") for r in payload_obj["raw_rows"]]

    out = bytearray()
    reg_idx = 0
    raw_idx = 0
    for flg in flags:
        if flg == 0:
            row_parts = [cols[c][reg_idx] for c in range(num_fields)]
            out.extend(delim.join(row_parts))
            out.extend(endings[reg_idx])
            reg_idx += 1
        else:
            out.extend(raw_rows[raw_idx])
            raw_idx += 1
    return bytes(out)


# ============================================================================
# 4. BCJ2 4-Stream Splitter (Main, Call E8, Jump E9, Selector)
# ============================================================================
def bcj2_four_stream_forward(data: bytes) -> Tuple[bytes, bytes]:
    if len(data) < 16:
        return data, b""
    main_stream = bytearray()
    call_stream = bytearray()
    jmp_stream = bytearray()
    selector_bits = bytearray()

    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        main_stream.append(b)
        if (b == 0xE8 or b == 0xE9) and i + 4 < n:
            rel = struct.unpack_from("<i", data, i + 1)[0]
            abs_addr = (rel + i + 5) & 0xFFFFFFFF
            if -0x02000000 <= rel <= 0x02000000:
                selector_bits.append(1)
                if b == 0xE8:
                    call_stream.extend(struct.pack(">I", abs_addr))
                else:
                    jmp_stream.extend(struct.pack(">I", abs_addr))
                i += 5
                continue
            else:
                selector_bits.append(0)
        i += 1

    if not call_stream and not jmp_stream:
        return data, b""

    # Сжимаем Call, Jump и Selector потоки независимыми LZMA2/Zstd потоками в aux
    cctx = zstd.ZstdCompressor(level=19)
    aux_packed = cctx.compress(
        struct.pack("<IIII", n, len(call_stream), len(jmp_stream), len(selector_bits))
        + bytes(call_stream)
        + bytes(jmp_stream)
        + bytes(selector_bits)
    )
    return bytes(main_stream), aux_packed


def bcj2_four_stream_inverse(main_data: bytes, aux: bytes) -> bytes:
    if not aux:
        return main_data
    dctx = zstd.ZstdDecompressor()
    unpacked = dctx.decompress(aux)
    orig_len, call_len, jmp_len, sel_len = struct.unpack_from("<IIII", unpacked, 0)
    offset = 16
    call_stream = unpacked[offset : offset + call_len]
    offset += call_len
    jmp_stream = unpacked[offset : offset + jmp_len]
    offset += jmp_len
    selector_bits = unpacked[offset : offset + sel_len]

    out = bytearray()
    c_pos = 0
    j_pos = 0
    s_pos = 0
    m_len = len(main_data)

    i = 0
    while i < m_len:
        b = main_data[i]
        out.append(b)
        cur_pos = len(out) - 1
        if (b == 0xE8 or b == 0xE9) and (cur_pos + 4 < orig_len) and s_pos < sel_len:
            sel = selector_bits[s_pos]
            s_pos += 1
            if sel == 1:
                if b == 0xE8:
                    abs_addr = struct.unpack_from(">I", call_stream, c_pos)[0]
                    c_pos += 4
                else:
                    abs_addr = struct.unpack_from(">I", jmp_stream, j_pos)[0]
                    j_pos += 4
                rel = (abs_addr - cur_pos - 5) & 0xFFFFFFFF
                out.extend(struct.pack("<I", rel))
        i += 1
    return bytes(out)


# ============================================================================
# 5. Zero-Run Suppression (RLE для длинных серий 0x00 в БД и образах дисков)
# ============================================================================
_ZERO64 = b"\x00" * 64


def zero_run_forward(data: bytes) -> Tuple[bytes, bytes]:
    if data.count(0) < 64:
        return data, b""
    out = bytearray()
    i = 0
    n = len(data)
    find = data.find
    pack = struct.pack
    while i < n:
        z = find(b"\x00", i)
        if z == -1:
            out.extend(data[i:])
            break
        if z > i:
            out.extend(data[i:z])
        limit = min(n, z + 65535)
        end = z + 1
        while end + 64 <= limit and data[end : end + 64] == _ZERO64:
            end += 64
        while end < limit and data[end] == 0:
            end += 1
        run = end - z
        out.append(0)
        out.extend(pack("<H", run))
        i = end
    if len(out) >= len(data):
        return data, b""
    return bytes(out), b"\x01"


def zero_run_inverse(data: bytes, aux: bytes) -> bytes:
    if not aux:
        return data
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 0 and i + 2 < n:
            run = struct.unpack_from("<H", data, i + 1)[0]
            out.extend(b"\x00" * run)
            i += 3
        else:
            out.append(b)
            i += 1
    return bytes(out)


# ============================================================================
# 6. PNG Unfilter + YCgCo-R + Bit-Exact Reflate IDAT Reconstruction
# ============================================================================
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    elif pb <= pc:
        return b
    return c


def png_unfilter_ycgco_forward(data: bytes) -> Tuple[bytes, bytes]:
    if not data.startswith(PNG_SIG) or len(data) < 33:
        return data, b""
    try:
        pos = 8
        chunks_meta = []
        idat_Parts: List[bytes] = []
        width = height = bit_depth = color_type = interlace = 0

        while pos + 8 <= len(data):
            length = struct.unpack_from(">I", data, pos)[0]
            ctype = data[pos + 4 : pos + 8]
            cbody = data[pos + 8 : pos + 8 + length]
            ccrc = data[pos + 8 + length : pos + 12 + length]
            if len(cbody) != length or len(ccrc) != 4:
                return data, b""
            expected_crc = struct.unpack_from(">I", ccrc, 0)[0]
            if (zlib.crc32(ctype + cbody) & 0xFFFFFFFF) != expected_crc:
                return data, b""
            if ctype == b"IHDR" and length == 13:
                width, height, bit_depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", cbody)
            if ctype == b"IDAT":
                chunks_meta.append(("IDAT", length))
                idat_Parts.append(cbody)
            else:
                chunks_meta.append(("RAW", ctype.decode("latin1"), cbody.decode("latin1"), ccrc.decode("latin1")))
            pos += 12 + length
            if ctype == b"IEND":
                break

        if (
            pos != len(data)
            or not idat_Parts
            or width <= 0
            or height <= 0
            or interlace != 0
            or bit_depth != 8
            or color_type not in (2, 6)
        ):
            return data, b""

        bpp = 3 if color_type == 2 else 4
        stride = width * bpp
        compressed_idat = b"".join(idat_Parts)
        raw_scanlines = zlib.decompress(compressed_idat)
        if len(raw_scanlines) != height * (1 + stride):
            return data, b""

        # Снимаем построчный фильтр PNG (None=0, Sub=1, Up=2, Avg=3, Paeth=4)
        filter_bytes = bytearray(height)
        unfiltered = bytearray(height * stride)
        prev_row = bytearray(stride)

        for y in range(height):
            row_start = y * (1 + stride)
            ftype = raw_scanlines[row_start]
            filter_bytes[y] = ftype
            cur_in = raw_scanlines[row_start + 1 : row_start + 1 + stride]
            dst_off = y * stride
            if ftype == 0:
                unfiltered[dst_off : dst_off + stride] = cur_in
                prev_row = cur_in
                continue
            cur_out = bytearray(stride)
            if ftype == 1:
                for x in range(stride):
                    a = cur_out[x - bpp] if x >= bpp else 0
                    cur_out[x] = (cur_in[x] + a) & 0xFF
            elif ftype == 2:
                for x in range(stride):
                    cur_out[x] = (cur_in[x] + prev_row[x]) & 0xFF
            elif ftype == 3:
                for x in range(stride):
                    a = cur_out[x - bpp] if x >= bpp else 0
                    cur_out[x] = (cur_in[x] + ((a + prev_row[x]) >> 1)) & 0xFF
            elif ftype == 4:
                for x in range(stride):
                    a = cur_out[x - bpp] if x >= bpp else 0
                    b = prev_row[x]
                    c = prev_row[x - bpp] if x >= bpp else 0
                    cur_out[x] = (cur_in[x] + _paeth_predictor(a, b, c)) & 0xFF
            else:
                return data, b""
            unfiltered[dst_off : dst_off + stride] = cur_out
            prev_row = cur_out

        # Применяем обратимое лифтинг-преобразование YCgCo-R к каналам RGB
        if bpp == 3:
            ycgco_raster = ycgco_r_forward(bytes(unfiltered))
        else:
            total_px = width * height
            rgb_only = bytearray(total_px * 3)
            mv = memoryview(unfiltered)
            rgb_only[0::3] = mv[0::4]
            rgb_only[1::3] = mv[1::4]
            rgb_only[2::3] = mv[2::4]
            alpha_only = bytes(mv[3::4])
            ycgco_raster = ycgco_r_forward(bytes(rgb_only)) + alpha_only

        # Используем бит FLEVEL заголовка zlib для выбора приоритетного порядка уровней 1..9
        flevel = (compressed_idat[1] >> 6) & 0x03 if len(compressed_idat) >= 2 else 2
        if flevel == 3:
            try_order = (9, 8, 7, 6, 5, 4, 3, 2, 1)
        elif flevel == 0:
            try_order = (1, 2, 3, 4, 5, 6, 7, 8, 9)
        elif flevel == 1:
            try_order = (5, 4, 3, 2, 6, 9, 1, 7, 8)
        else:
            try_order = (6, 9, 1, 5, 7, 8, 4, 3, 2)

        matched_level = -1
        for lvl in try_order:
            cand = zlib.compress(raw_scanlines, lvl)
            if cand == compressed_idat:
                matched_level = lvl
                break
        if matched_level == -1:
            # Не дублируем сжатый IDAT поверх растра, если PNG сжат нестандартным кодером (Zopfli)
            return data, b""

        recipe = {
            "w": width,
            "h": height,
            "bpp": bpp,
            "filters": bytes(filter_bytes).decode("latin1"),
            "chunks": chunks_meta,
            "zlib_level": matched_level,
        }
        aux_blob = zstd.ZstdCompressor(level=19).compress(json.dumps(recipe, separators=(",", ":")).encode("utf-8"))
        return ycgco_raster, aux_blob
    except Exception:
        return data, b""


def png_unfilter_ycgco_inverse(ycgco_raster: bytes, aux: bytes) -> bytes:
    if not aux:
        return ycgco_raster
    recipe = json.loads(zstd.ZstdDecompressor().decompress(aux).decode("utf-8"))
    width = recipe["w"]
    height = recipe["h"]
    bpp = recipe["bpp"]
    filter_bytes = recipe["filters"].encode("latin1")
    stride = width * bpp

    if bpp == 3:
        unfiltered = ycgco_r_inverse(ycgco_raster)
    else:
        total_px = width * height
        rgb_part = ycgco_r_inverse(ycgco_raster[: total_px * 3])
        alpha_part = ycgco_raster[total_px * 3 :]
        unfiltered_ba = bytearray(total_px * 4)
        mv_rgb = memoryview(rgb_part)
        unfiltered_ba[0::4] = mv_rgb[0::3]
        unfiltered_ba[1::4] = mv_rgb[1::3]
        unfiltered_ba[2::4] = mv_rgb[2::3]
        unfiltered_ba[3::4] = alpha_part
        unfiltered = bytes(unfiltered_ba)

    if recipe["zlib_level"] == -1:
        compressed_idat = recipe["penalty"].encode("latin1")
    else:
        raw_scanlines = bytearray(height * (1 + stride))
        prev_row = bytearray(stride)
        for y in range(height):
            ftype = filter_bytes[y]
            row_out_start = y * (1 + stride)
            raw_scanlines[row_out_start] = ftype
            cur_raw = unfiltered[y * stride : (y + 1) * stride]
            for x in range(stride):
                a = cur_raw[x - bpp] if x >= bpp else 0
                b = prev_row[x]
                c = prev_row[x - bpp] if x >= bpp else 0
                val = cur_raw[x]
                if ftype == 0:
                    filt = val
                elif ftype == 1:
                    filt = (val - a) & 0xFF
                elif ftype == 2:
                    filt = (val - b) & 0xFF
                elif ftype == 3:
                    filt = (val - ((a + b) >> 1)) & 0xFF
                else:
                    filt = (val - _paeth_predictor(a, b, c)) & 0xFF
                raw_scanlines[row_out_start + 1 + x] = filt
            prev_row = cur_raw
        compressed_idat = zlib.compress(bytes(raw_scanlines), recipe["zlib_level"])

    out_png = bytearray(PNG_SIG)
    idat_cursor = 0
    for item in recipe["chunks"]:
        if item[0] == "IDAT":
            clen = item[1]
            cbody = compressed_idat[idat_cursor : idat_cursor + clen]
            idat_cursor += clen
            crc = zlib.crc32(b"IDAT" + cbody) & 0xFFFFFFFF
            out_png.extend(struct.pack(">I", clen))
            out_png.extend(b"IDAT")
            out_png.extend(cbody)
            out_png.extend(struct.pack(">I", crc))
        else:
            ctype = item[1].encode("latin1")
            cbody = item[2].encode("latin1")
            ccrc = item[3].encode("latin1")
            out_png.extend(struct.pack(">I", len(cbody)))
            out_png.extend(ctype)
            out_png.extend(cbody)
            out_png.extend(ccrc)
    return bytes(out_png)


# ============================================================================
# 7. RIFF WAV Mid-Side + Byte-Shuffle Decorrelation (Bit-Exact Reconstruction)
# ============================================================================
def riff_pcm_midside_forward(data: bytes) -> Tuple[bytes, bytes]:
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return data, b""
    # Ищем чанки "fmt " и "data"
    pos = 12
    data_offset = -1
    data_size = 0
    audio_format = 0
    num_channels = 0
    bits_per_sample = 0
    while pos + 8 <= len(data):
        cid = data[pos : pos + 4]
        csz = struct.unpack_from("<I", data, pos + 4)[0]
        if cid == b"fmt " and csz >= 16 and pos + 8 + csz <= len(data):
            audio_format, num_channels, _, _, _, bits_per_sample = struct.unpack_from(
                "<HHIIHH", data, pos + 8
            )
        elif cid == b"data" and pos + 8 + csz <= len(data):
            data_offset = pos + 8
            data_size = csz
            break
        pos += 8 + csz + (csz & 1)

    if (
        data_offset == -1
        or data_size < 16
        or audio_format != 1
        or bits_per_sample != 16
        or num_channels not in (1, 2)
    ):
        return data, b""

    header_prefix = data[:data_offset]
    pcm_body = data[data_offset : data_offset + data_size]
    trailer_suffix = data[data_offset + data_size :]

    if num_channels == 2:
        decorrelated = mid_side_pcm16_forward(pcm_body)
        mode_flag = 1
    else:
        decorrelated = pcm_body
        mode_flag = 2
    shuffled = byte_shuffle_forward(decorrelated, 2)
    delta_encoded = delta_forward(shuffled, 1)

    aux = zstd.ZstdCompressor(level=19).compress(
        struct.pack("<BII", mode_flag, len(header_prefix), len(trailer_suffix))
        + header_prefix
        + trailer_suffix
    )
    return delta_encoded, aux


def riff_pcm_midside_inverse(transformed: bytes, aux: bytes) -> bytes:
    if not aux:
        return transformed
    unpacked_aux = zstd.ZstdDecompressor().decompress(aux)
    mode_flag = 1
    if len(unpacked_aux) >= 9:
        cand_mode, cand_hdr, cand_trl = struct.unpack_from("<BII", unpacked_aux, 0)
        if cand_mode in (1, 2) and 9 + cand_hdr + cand_trl == len(unpacked_aux):
            mode_flag = cand_mode
            header_prefix = unpacked_aux[9 : 9 + cand_hdr]
            trailer_suffix = unpacked_aux[9 + cand_hdr : 9 + cand_hdr + cand_trl]
        else:
            hdr_len, trl_len = struct.unpack_from("<II", unpacked_aux, 0)
            header_prefix = unpacked_aux[8 : 8 + hdr_len]
            trailer_suffix = unpacked_aux[8 + hdr_len : 8 + hdr_len + trl_len]
    else:
        hdr_len, trl_len = struct.unpack_from("<II", unpacked_aux, 0)
        header_prefix = unpacked_aux[8 : 8 + hdr_len]
        trailer_suffix = unpacked_aux[8 + hdr_len : 8 + hdr_len + trl_len]

    shuffled = delta_inverse(transformed, 1)
    decorrelated = byte_shuffle_inverse(shuffled, 2)
    pcm_body = mid_side_pcm16_inverse(decorrelated) if mode_flag == 1 else decorrelated
    return header_prefix + pcm_body + trailer_suffix
