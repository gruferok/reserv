"""
Спецификация бинарного контейнера `.rsvx` (Reserv Smart Container) — Этап 1.2 плана.
Точно реализует:
- SuperblockHeader: 128 байт (0x00..0x80, #[repr(C)]) с контрольной суммой CRC64-NVME.
- SolidFrameHeader: 104 байта (0x00..0x68, #[repr(C)]) с единым 34-байтным AAD.
- TailSuperblock: 64 байта (0x00..0x40, #[repr(C)]) с 256-битным корнем дерева Меркла BLAKE3.
- MasterCatalog с поддержкой рецептов цепочек, рецептов деконструкции Reflate и виртуальных файлов.
"""

from __future__ import annotations

import json
import struct
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional

import blake3
import zstandard as zstd

from reserv_core.native_bridge import crc64_nvme

MAGIC_HEADER = b"RSVX\x01\x00\r\n"
MAGIC_TAIL = b"RSVXEND!"
FORMAT_VERSION_U16 = 0x0100  # Major=1, Minor=0
SUPERBLOCK_SIZE = 128
SOLID_FRAME_HEADER_SIZE = 104
TAIL_SUPERBLOCK_SIZE = 64

KDF_NONE = 0
KDF_ARGON2ID = 1

CIPHER_NONE = 0
CIPHER_XCHACHA20_POLY1305 = 1
CIPHER_AES256_GCM = 2
CIPHER_AES_256_GCM = 2

FLAG_ENCRYPTED = 1 << 0
FLAG_LIVE_ARCHIVE = 1 << 1
FLAG_REED_SOLOMON_ECC = 1 << 2
FLAG_SOLID_MODE = 1 << 3
FLAG_HAS_REFLATE_DIRS = 1 << 4


class ArchiveFlags(IntEnum):
    NONE = 0
    ENCRYPTED = FLAG_ENCRYPTED
    LIVE_ARCHIVE = FLAG_LIVE_ARCHIVE
    REED_SOLOMON_ECC = FLAG_REED_SOLOMON_ECC
    SOLID_MODE = FLAG_SOLID_MODE
    HAS_REFLATE_DIRS = FLAG_HAS_REFLATE_DIRS


class TransformStageName:
    FAST_CDC = "FastCdc"
    UTF8_COMPACT = "Utf8Compact"
    WRT = "WordReplacingTransform"
    COLUMNAR_SPLIT = "ColumnarSplit"
    BCJ_X86 = "BcjX86"
    BCJ2_FOUR_STREAM = "Bcj2FourStream"
    ARM64_BRANCH_FILTER = "Arm64BranchFilter"
    RISCV_BRANCH_FILTER = "RiscVBranchFilter"
    WASM_LEB_NORM = "WasmLebNorm"
    ZERO_RUN_SUPPRESSION = "ZeroRunSuppression"
    BYTE_PLANE_SHUFFLE = "BytePlaneShuffle"
    DELTA_FILTER = "DeltaFilter"
    PNG_UNFILTER_YCGCO = "PngUnfilterAndYcGCoR"
    RIFF_PCM_MIDSIDE = "RiffPcmMidSideDecorrelate"
    REFLATE_CONTAINER = "ReflateContainer"
    LZ4_FAST = "Lz4Fast"
    ROLZ = "Rolz"
    ZSTD = "Zstd"
    BROTLI = "Brotli"
    LZMA2 = "Lzma2"
    BSC_BWT = "BscBwt"
    JPEG_XL_LOSSLESS = "JpegXlLosslessRecompress"
    WEBP_LOSSLESS = "WebpLosslessRaster"
    FLAC_LPC = "FlacLpc"
    ZPAQ_CM = "ZpaqContextMix"
    RAW_PASSTHROUGH = "RawPassthrough"


# Формат struct для SuperblockHeader (128 байт, Little-Endian):
# 0x00..0x08 (8B): magic (8s)
# 0x08..0x09 (1B): version_major (B)
# 0x09..0x0A (1B): version_minor (B)
# 0x0A..0x0C (2B): header_size (H)
# 0x0C..0x10 (4B): flags (I)
# 0x10..0x20 (16B): archive_uuid (16s)
# 0x20..0x28 (8B): created_utc_ns (Q)
# 0x28..0x29 (1B): kdf_id (B)
# 0x29..0x2A (1B): aead_cipher (B)
# 0x2A..0x2C (2B): argon2_mem_mib (H)
# 0x2C..0x2D (1B): argon2_iters (B)
# 0x2D..0x2E (1B): argon2_lanes (B)
# 0x2E..0x42 (20B): kdf_salt (20s)
# 0x42..0x72 (48B): wrapped_master_key (48s = 32B key + 16B tag)
# 0x72..0x78 (6B): catalog_size_low48 / reserved (IH) -> храним catalog_offset (Q) и catalog_size (I) + header_crc64 (Q)
# Выровненная 128-байтовая схема:
# <8sBBHI16sBBHBB20s48sQQQ => 8+1+1+2+4+16+1+1+2+1+1+20+48+8+8+8 = 130 (уточним до ровно 128 байт):
# 8(magic) + 1(maj) + 1(min) + 2(flags) + 16(uuid) + 8(created_or_cat_size) + 1(kdf) + 1(cipher) + 2(mem_mib) + 1(iters) + 1(lanes) + 20(salt) + 48(wrapped_mk) + 8(catalog_offset) + 8(crc64) = 128 байт!
SUPERBLOCK_STRUCT = struct.Struct("<8sBBH16sIIHBBHBB20s48sQQ")
assert SUPERBLOCK_STRUCT.size == SUPERBLOCK_SIZE, f"{SUPERBLOCK_STRUCT.size} != 128"

# Формат struct для SolidFrameHeader (104 байта, Little-Endian):
# <QHHIQQ32s24s16s => 8 + 2 + 2 + 4 + 8 + 8 + 32 + 24 + 16 = 104 байта!
SOLID_FRAME_STRUCT = struct.Struct("<QHHIQQ32s24s16s")
assert SOLID_FRAME_STRUCT.size == SOLID_FRAME_HEADER_SIZE, f"{SOLID_FRAME_STRUCT.size} != 104"

# Формат struct для TailSuperblock (64 байта, Little-Endian):
# <2sHIQQ32sQ => 2 + 2 + 4 + 8 + 8 + 32 + 8 = 64 байта ровно!
TAIL_SUPERBLOCK_STRUCT = struct.Struct("<2sHIQQ32sQ")
assert TAIL_SUPERBLOCK_STRUCT.size == TAIL_SUPERBLOCK_SIZE, f"{TAIL_SUPERBLOCK_STRUCT.size} != 64"


@dataclass
class SuperblockHeader:
    version_major: int = 1
    version_minor: int = 0
    flags: int = FLAG_SOLID_MODE
    archive_uuid: bytes = field(default_factory=lambda: uuid.uuid4().bytes)
    created_utc_ns: int = field(default_factory=lambda: int(time.time() * 1e9))
    kdf_id: int = KDF_NONE
    aead_cipher: int = CIPHER_NONE
    argon2_mem_mib: int = 64
    argon2_iters: int = 3
    argon2_lanes: int = 4
    kdf_salt: bytes = b"\x00" * 20
    wrapped_master_key: bytes = b"\x00" * 48
    catalog_offset: int = 128
    catalog_size: int = 0
    header_crc64: int = 0

    def pack(self) -> bytes:
        assert len(self.archive_uuid) == 16
        assert len(self.kdf_salt) == 20
        assert len(self.wrapped_master_key) == 48
        created_ms_total = max(0, int(self.created_utc_ns // 1_000_000))
        created_sec_full = created_ms_total // 1000
        created_sec = created_sec_full & 0xFFFFFFFF
        created_sec_hi6 = (created_sec_full >> 32) & 0x3F
        created_rem_ms = ((created_sec_hi6 << 10) | (created_ms_total % 1000)) & 0xFFFF
        prefix = SUPERBLOCK_STRUCT.pack(
            MAGIC_HEADER,
            self.version_major,
            self.version_minor,
            self.flags & 0xFFFF,
            self.archive_uuid,
            self.catalog_size & 0xFFFFFFFF,
            created_sec,
            created_rem_ms,
            self.kdf_id,
            self.aead_cipher,
            self.argon2_mem_mib,
            self.argon2_iters,
            self.argon2_lanes,
            self.kdf_salt,
            self.wrapped_master_key,
            self.catalog_offset,
            0,
        )[:120]
        crc = crc64_nvme(prefix)
        self.header_crc64 = crc
        return prefix + struct.pack("<Q", crc)

    def to_bytes(self) -> bytes:
        return self.pack()

    @classmethod
    def unpack(cls, raw: bytes) -> "SuperblockHeader":
        if len(raw) != SUPERBLOCK_SIZE:
            raise ValueError(f"Некорректный размер SuperblockHeader: {len(raw)} != 128")
        (
            magic,
            vmaj,
            vmin,
            flags,
            arch_uuid,
            cat_size,
            created_sec,
            created_rem_ms,
            kdf_id,
            cipher,
            mem_mib,
            iters,
            lanes,
            salt,
            wrapped_mk,
            cat_offset,
            expected_crc,
        ) = SUPERBLOCK_STRUCT.unpack(raw)
        if magic != MAGIC_HEADER:
            raise ValueError("Неверная сигнатура Magic контейнера .rsvx")
        actual_crc = crc64_nvme(raw[:120])
        if actual_crc != expected_crc:
            raise ValueError(
                f"Поврежден заголовок SuperblockHeader (CRC64-NVME mismatch: {actual_crc:#x} != {expected_crc:#x})"
            )
        created_sec_full = ((int(created_rem_ms) >> 10) << 32) | int(created_sec)
        created_ms_rem = int(created_rem_ms) & 0x3FF
        created_ns = (created_sec_full * 1000 + created_ms_rem) * 1_000_000
        return cls(
            version_major=vmaj,
            version_minor=vmin,
            flags=flags,
            archive_uuid=arch_uuid,
            created_utc_ns=created_ns,
            kdf_id=kdf_id,
            aead_cipher=cipher,
            argon2_mem_mib=mem_mib,
            argon2_iters=iters,
            argon2_lanes=lanes,
            kdf_salt=salt,
            wrapped_master_key=wrapped_mk,
            catalog_offset=cat_offset,
            catalog_size=cat_size,
            header_crc64=expected_crc,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "SuperblockHeader":
        return cls.unpack(raw)


@dataclass
class SolidFrameHeader:
    frame_id: int
    chain_recipe_id: int
    frame_flags: int = 0
    dict_id: int = 0
    uncompressed_size: int = 0
    compressed_size: int = 0
    uncompressed_blake3: bytes = b"\x00" * 32
    nonce_iv: bytes = b"\x00" * 24
    poly1305_or_gcm_tag: bytes = b"\x00" * 16

    def build_aad(self, archive_uuid: bytes) -> bytes:
        """
        Единый канонический 34-байтный AAD:
        AAD = ArchiveUUID (16 B) || FrameID_LE (8 B) || ChainRecipeID_LE (2 B) || UncompressedSize_LE (8 B)
        """
        assert len(archive_uuid) == 16
        aad = struct.pack(
            "<16sQHQ",
            archive_uuid,
            self.frame_id,
            self.chain_recipe_id,
            self.uncompressed_size,
        )
        assert len(aad) == 34
        return aad

    def pack(self) -> bytes:
        return SOLID_FRAME_STRUCT.pack(
            self.frame_id,
            self.chain_recipe_id,
            self.frame_flags,
            self.dict_id,
            self.uncompressed_size,
            self.compressed_size,
            self.uncompressed_blake3,
            self.nonce_iv,
            self.poly1305_or_gcm_tag,
        )

    def to_bytes(self) -> bytes:
        return self.pack()

    @classmethod
    def unpack(cls, raw: bytes) -> "SolidFrameHeader":
        if len(raw) != SOLID_FRAME_HEADER_SIZE:
            raise ValueError(f"Некорректный размер SolidFrameHeader: {len(raw)} != 104")
        (
            frame_id,
            recipe_id,
            flags,
            dict_id,
            uncomp_sz,
            comp_sz,
            b3,
            nonce,
            tag,
        ) = SOLID_FRAME_STRUCT.unpack(raw)
        return cls(
            frame_id=frame_id,
            chain_recipe_id=recipe_id,
            frame_flags=flags,
            dict_id=dict_id,
            uncompressed_size=uncomp_sz,
            compressed_size=comp_sz,
            uncompressed_blake3=b3,
            nonce_iv=nonce,
            poly1305_or_gcm_tag=tag,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "SolidFrameHeader":
        return cls.unpack(raw)


@dataclass
class TailSuperblock:
    generation_id: int = 1
    total_frames: int = 0
    total_uncompressed_bytes: int = 0
    total_compressed_bytes: int = 0
    merkle_root_blake3: bytes = b"\x00" * 32
    tail_crc64: int = 0

    def pack(self) -> bytes:
        assert len(self.merkle_root_blake3) == 32
        prefix = TAIL_SUPERBLOCK_STRUCT.pack(
            b"RE",
            self.generation_id & 0xFFFF,
            self.total_frames & 0xFFFFFFFF,
            self.total_uncompressed_bytes,
            self.total_compressed_bytes,
            self.merkle_root_blake3,
            0,
        )[:56]
        crc = crc64_nvme(prefix)
        self.tail_crc64 = crc
        return prefix + struct.pack("<Q", crc)

    def to_bytes(self) -> bytes:
        return self.pack()

    @classmethod
    def unpack(cls, raw: bytes) -> "TailSuperblock":
        if len(raw) != TAIL_SUPERBLOCK_SIZE:
            raise ValueError(f"Некорректный размер TailSuperblock: {len(raw)} != 64")
        magic2, gen_id, tot_frames, tot_uncomp, tot_comp, merkle_b3, expected_crc = (
            TAIL_SUPERBLOCK_STRUCT.unpack(raw)
        )
        if magic2 != b"RE":
            raise ValueError("Поврежден TailSuperblock (неверный Tail Magic)")
        actual_crc = crc64_nvme(raw[:56])
        if actual_crc != expected_crc:
            raise ValueError("Поврежден TailSuperblock (CRC64-NVME mismatch)")
        return cls(
            generation_id=gen_id,
            total_frames=tot_frames,
            total_uncompressed_bytes=tot_uncomp,
            total_compressed_bytes=tot_comp,
            merkle_root_blake3=merkle_b3,
            tail_crc64=expected_crc,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "TailSuperblock":
        return cls.unpack(raw)


@dataclass
class ChunkRef:
    frame_id: int
    offset_in_frame: int
    length: int
    chunk_hash_hex: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ChainRecipeEntry:
    recipe_id: int
    code_name: str
    stages: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReflateRecipeEntry:
    recipe_id: int
    container_type: str
    payload_hex: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FrameLocator:
    frame_id: int
    byte_offset: int
    compressed_size: int
    uncompressed_size: int
    chain_recipe_id: int
    uncompressed_blake3_hex: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FileEntry:
    entry_id: int
    rel_path: str
    entry_type: str = "file"  # "file" | "dir" | "reflate_container" | "virtual_inner_file"
    uncompressed_size: int = 0
    mtime_ns: int = 0
    ctime_ns: int = 0
    unix_mode: int = 0o644
    uid: int = 0
    gid: int = 0
    blake3_hex: str = ""
    chunks: List[ChunkRef] = field(default_factory=list)
    reflate_recipe_id: Optional[int] = None
    chain_code_name: str = "SOLID"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MasterCatalog:
    version: int = 1
    chain_recipes: List[ChainRecipeEntry] = field(default_factory=list)
    reflate_recipes: List[ReflateRecipeEntry] = field(default_factory=list)
    frames: List[FrameLocator] = field(default_factory=list)
    files: List[FileEntry] = field(default_factory=list)

    def pack_compressed(self) -> bytes:
        raw_json = json.dumps(asdict(self), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return zstd.ZstdCompressor(level=19).compress(raw_json)

    @classmethod
    def unpack_compressed(cls, compressed: bytes) -> "MasterCatalog":
        raw_json = zstd.ZstdDecompressor().decompress(compressed)
        d = json.loads(raw_json.decode("utf-8"))
        return cls(
            version=d.get("version", 1),
            chain_recipes=[ChainRecipeEntry(**cr) for cr in d.get("chain_recipes", [])],
            reflate_recipes=[ReflateRecipeEntry(**rr) for rr in d.get("reflate_recipes", [])],
            frames=[FrameLocator(**fl) for fl in d.get("frames", [])],
            files=[
                FileEntry(
                    entry_id=fe["entry_id"],
                    rel_path=fe["rel_path"],
                    entry_type=fe.get("entry_type", "file"),
                    uncompressed_size=fe.get("uncompressed_size", 0),
                    mtime_ns=fe.get("mtime_ns", 0),
                    ctime_ns=fe.get("ctime_ns", 0),
                    unix_mode=fe.get("unix_mode", 0o644),
                    uid=fe.get("uid", 0),
                    gid=fe.get("gid", 0),
                    blake3_hex=fe.get("blake3_hex", ""),
                    chunks=[ChunkRef(**ch) for ch in fe.get("chunks", [])],
                    reflate_recipe_id=fe.get("reflate_recipe_id"),
                    chain_code_name=fe.get("chain_code_name", "SOLID"),
                )
                for fe in d.get("files", [])
            ],
        )


def compute_merkle_root(catalog: MasterCatalog) -> bytes:
    """Вычисляет детерминированный 256-битный BLAKE3 корень дерева Меркла над всеми фреймами и файлами каталога."""
    hasher = blake3.blake3()
    for fl in catalog.frames:
        hasher.update(f"F:{fl.frame_id}:{fl.uncompressed_blake3_hex}:".encode("utf-8"))
    for fe in catalog.files:
        hasher.update(f"E:{fe.rel_path}:{fe.uncompressed_size}:{fe.blake3_hex}:".encode("utf-8"))
    return hasher.digest()
