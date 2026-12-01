"""
FFI-мост к скомпилированному нативному C++20 модулю `bin/libreserv_native.so`.
Обеспечивает скорость уровня C++/SIMD для:
- CRC64-NVME (полином 0x9A6C9329AC4BC9B5)
- FastCDC (Gear Rolling Hash Content-Defined Chunking)
- Векторизованного извлечения 24 статистических признаков и 64-битного SimHash
- Обратимых препроцессоров: BCJ x86 (+5/-5), ARM64 BL, RISC-V JAL, BytePlaneShuffle,
  DeltaFilter, Mid-Side PCM16 Lifting, YCgCo-R Lifting, BWT+MTF.
"""

import ctypes
import subprocess
from pathlib import Path
from typing import List, Tuple

import sys
import os
import threading

ROOT_DIR = Path(__file__).resolve().parent.parent
LIB_NAME = "libreserv_native.dll" if sys.platform == "win32" else "libreserv_native.so"
SO_PATH = ROOT_DIR / "bin" / LIB_NAME
CPP_SRC = ROOT_DIR / "native" / "reserv_native.cpp"
_PROBE_TLS = threading.local()


def _ensure_compiled() -> ctypes.CDLL:
    needs_build = (not SO_PATH.exists()) or (
        CPP_SRC.exists() and CPP_SRC.stat().st_mtime_ns > SO_PATH.stat().st_mtime_ns
    )
    if needs_build:
        SO_PATH.parent.mkdir(parents=True, exist_ok=True)
        gxx = "g++"
        if sys.platform == "win32":
            nuitka_gxx = Path(os.environ.get("USERPROFILE", "")) / "AppData/Local/Nuitka/Nuitka/Cache/downloads/gcc/x86_64/14.2.0posix-19.1.1-12.0.0-msvcrt-r2/mingw64/bin/g++.exe"
            if nuitka_gxx.exists():
                gxx = str(nuitka_gxx)
        flags = ["-std=c++20", "-O3", "-march=native", "-shared"]
        if sys.platform == "win32":
            flags.extend(["-static", "-static-libgcc", "-static-libstdc++"])
        else:
            flags.append("-fPIC")
        subprocess.run(
            [
                gxx,
                *flags,
                str(CPP_SRC),
                "-o",
                str(SO_PATH),
            ],
            check=True,
        )
    lib = ctypes.CDLL(str(SO_PATH))

    # 1. uint64_t reserv_crc64_nvme(const uint8_t* data, size_t len)
    lib.reserv_crc64_nvme.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.reserv_crc64_nvme.restype = ctypes.c_uint64

    # 2. size_t reserv_fastcdc_chunk(data, len, min_size, avg_size, max_size, out_boundaries, max_boundaries)
    lib.reserv_fastcdc_chunk.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_size_t,
    ]
    lib.reserv_fastcdc_chunk.restype = ctypes.c_size_t

    # 3. void reserv_extract_features(data, len, total_size, magic_id, sub_type, out_features_24, out_simhash)
    lib.reserv_extract_features.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_double),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.reserv_extract_features.restype = None

    # 4. BCJ x86
    for fn_name in (
        "reserv_bcj_x86_forward",
        "reserv_bcj_x86_inverse",
        "reserv_arm64_bl_forward",
        "reserv_arm64_bl_inverse",
        "reserv_riscv_jal_forward",
        "reserv_riscv_jal_inverse",
        "reserv_mid_side_pcm16_forward",
        "reserv_mid_side_pcm16_inverse",
        "reserv_ycgco_r_forward",
        "reserv_ycgco_r_inverse",
    ):
        fn = getattr(lib, fn_name)
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        fn.restype = None

    # 5. Byte shuffle & Delta
    for fn_name in (
        "reserv_byte_shuffle_forward",
        "reserv_byte_shuffle_inverse",
        "reserv_delta_forward",
        "reserv_delta_inverse",
    ):
        fn = getattr(lib, fn_name)
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint8, ctypes.c_char_p]
        fn.restype = None

    # 6. BWT + MTF
    lib.reserv_bwt_mtf_forward.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.reserv_bwt_mtf_forward.restype = ctypes.c_uint32

    lib.reserv_bwt_mtf_inverse.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_char_p,
    ]
    lib.reserv_bwt_mtf_inverse.restype = None

    return lib


_LIB = _ensure_compiled()


def crc64_nvme(data: bytes) -> int:
    return int(_LIB.reserv_crc64_nvme(data, len(data)))


def fastcdc_boundaries(
    data: bytes,
    min_size: int = 8192,
    avg_size: int = 32768,
    max_size: int = 65536,
) -> List[Tuple[int, int]]:
    n = len(data)
    if n == 0:
        return []
    max_cuts = (n // max(64, min_size)) + 4
    out_arr = (ctypes.c_uint64 * max_cuts)()
    count = int(
        _LIB.reserv_fastcdc_chunk(
            data,
            n,
            min_size,
            avg_size,
            max_size,
            out_arr,
            max_cuts,
        )
    )
    chunks: List[Tuple[int, int]] = []
    prev = 0
    for i in range(count):
        end = int(out_arr[i])
        chunks.append((prev, end))
        prev = end
    if prev < n:
        chunks.append((prev, n))
    return chunks


def extract_core_features(
    sample: bytes,
    total_file_size: int,
    magic_class_id: int,
    container_sub_type: int,
) -> Tuple[List[float], int]:
    feats = (ctypes.c_double * 24)()
    simhash = ctypes.c_uint64(0)
    _LIB.reserv_extract_features(
        sample,
        len(sample),
        total_file_size,
        magic_class_id,
        container_sub_type,
        feats,
        ctypes.byref(simhash),
    )
    return [float(feats[i]) for i in range(24)], int(simhash.value)


def bcj_x86_forward(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_bcj_x86_forward(data, len(data), out)
    return out.raw


def bcj_x86_inverse(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_bcj_x86_inverse(data, len(data), out)
    return out.raw


def arm64_bl_forward(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_arm64_bl_forward(data, len(data), out)
    return out.raw


def arm64_bl_inverse(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_arm64_bl_inverse(data, len(data), out)
    return out.raw


def riscv_jal_forward(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_riscv_jal_forward(data, len(data), out)
    return out.raw


def riscv_jal_inverse(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_riscv_jal_inverse(data, len(data), out)
    return out.raw


def byte_shuffle_forward(data: bytes, elem_bytes: int = 4) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_byte_shuffle_forward(data, len(data), elem_bytes, out)
    return out.raw


def byte_shuffle_inverse(data: bytes, elem_bytes: int = 4) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_byte_shuffle_inverse(data, len(data), elem_bytes, out)
    return out.raw


def delta_forward(data: bytes, stride: int = 1) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_delta_forward(data, len(data), stride, out)
    return out.raw


def delta_inverse(data: bytes, stride: int = 1) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_delta_inverse(data, len(data), stride, out)
    return out.raw


def mid_side_pcm16_forward(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_mid_side_pcm16_forward(data, len(data), out)
    return out.raw


def mid_side_pcm16_inverse(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_mid_side_pcm16_inverse(data, len(data), out)
    return out.raw


def ycgco_r_forward(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_ycgco_r_forward(data, len(data), out)
    return out.raw


def ycgco_r_inverse(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_ycgco_r_inverse(data, len(data), out)
    return out.raw


def ycgco_rgba_forward(data: bytes) -> bytes:
    return ycgco_r_forward(data)


def ycgco_rgba_inverse(data: bytes) -> bytes:
    return ycgco_r_inverse(data)


def fastcdc_chunk(
    data: bytes,
    min_size: int = 8192,
    avg_size: int = 32768,
    max_size: int = 65536,
) -> List[int]:
    return [end for _, end in fastcdc_boundaries(data, min_size=min_size, avg_size=avg_size, max_size=max_size)]


def extract_features_24(
    sample: bytes,
    total_file_size: int,
    magic_class_id: int = 0,
    container_sub_type: int = 0,
) -> Tuple[List[float], int]:
    import time
    import lz4.block
    import zstandard as zstd

    feats, simhash = extract_core_features(sample, total_file_size, magic_class_id, container_sub_type)
    probe = sample[:65536]
    n = len(probe)
    if n > 0:
        t0 = time.perf_counter()
        c_lz4 = lz4.block.compress(probe, mode="fast", acceleration=4, store_size=False)
        dt = max(1e-6, time.perf_counter() - t0)
        z_cctx = getattr(_PROBE_TLS, "zstd1", None)
        if z_cctx is None:
            z_cctx = zstd.ZstdCompressor(level=1)
            _PROBE_TLS.zstd1 = z_cctx
        c_zstd1 = z_cctx.compress(probe)
        r_lz4 = len(c_lz4) / n
        r_zstd1 = len(c_zstd1) / n
        feats[20] = r_lz4
        feats[21] = r_zstd1
        feats[22] = r_lz4 - r_zstd1
        feats[23] = (n / (1024.0 * 1024.0)) / dt
    else:
        feats[20] = 1.0
        feats[21] = 1.0
        feats[22] = 0.0
        feats[23] = 0.0
    return feats, simhash


def bwt_mtf_forward(data: bytes) -> Tuple[bytes, int]:
    out = ctypes.create_string_buffer(len(data))
    primary_idx = int(_LIB.reserv_bwt_mtf_forward(data, len(data), out))
    return out.raw, primary_idx


def bwt_mtf_inverse(data: bytes, primary_idx: int) -> bytes:
    out = ctypes.create_string_buffer(len(data))
    _LIB.reserv_bwt_mtf_inverse(data, len(data), primary_idx, out)
    return out.raw
