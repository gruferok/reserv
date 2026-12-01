"""
Криптографический модуль (`reserv-crypto`) — Этап 1.3 плана.
Реализует:
- Вывод ключа Argon2id из пароля и 160-битной соли (`salt: [u8; 20]`):
    derive_kek(password, salt_20b, params) -> 64 байта (K_KEK || K_auth).
- Иерархию ключей Envelope Encryption (`KeyHierarchy`):
    случайный 256-битный `MasterKey`, его упаковку/распаковку в 48-байтовое поле `wrapped_master_key`
    (32B ciphertext + 16B AEAD tag) и вывод подключей `K_data`, `K_meta`, `K_chunk_mac` через `blake3::derive_key`.
- Шифрование и расшифровку фреймов (`AES-256-GCM` и `XChaCha20-Poly1305`) с единым 34-байтным AAD:
    `AAD = ArchiveUUID (16 B) || FrameID_LE (8 B) || ChainRecipeID_LE (2 B) || UncompressedSize_LE (8 B)`.
"""

from __future__ import annotations

import hmac
import os
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

import blake3
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from reserv_core.format_spec import (
    CIPHER_AES256_GCM,
    CIPHER_NONE,
    CIPHER_XCHACHA20_POLY1305,
    KDF_ARGON2ID,
    KDF_NONE,
)


@dataclass
class Argon2Params:
    mem_cost_kib: int = 65536
    time_cost: int = 3
    parallelism: int = 4


def derive_kek(password: bytes, salt: bytes, params: Argon2Params) -> bytes:
    """
    Выводит 64-байтный ключевой материал (32 байта K_KEK || 32 байта K_auth)
    из пароля и 20-байтной (160-битной) соли через Argon2id.
    """
    if len(salt) != 20:
        raise ValueError(f"Размер соли Argon2id должен быть строго 20 байт (160 бит), получено {len(salt)}")
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.mem_cost_kib,
        parallelism=params.parallelism,
        hash_len=64,
        type=Type.ID,
    )


def _derive_subkey(master_key: bytes, context: str) -> bytes:
    return blake3.blake3(master_key, derive_key_context=context).digest()


def _hchacha20_subkey(key: bytes, nonce16: bytes) -> bytes:
    return blake3.blake3(nonce16, key=key).digest()


@dataclass
class KeyHierarchy:
    master_key: bytes
    k_data: bytes
    k_meta: bytes
    k_chunk_mac: bytes
    kdf_id: int = KDF_NONE
    cipher_id: int = CIPHER_NONE
    argon2_mem_mib: int = 64
    argon2_iters: int = 3
    argon2_lanes: int = 4
    kdf_salt: bytes = b"\x00" * 20
    wrapped_master_key: bytes = b"\x00" * 48


def create_key_hierarchy(
    password: Optional[str] = None,
    cipher_id: int = CIPHER_XCHACHA20_POLY1305,
    fast_kdf: bool = False,
) -> KeyHierarchy:
    """
    Создает иерархию ключей для архива `.rsvx`.
    Если `password` не задан или `cipher_id == CIPHER_NONE`, используется открытый режим (`CIPHER_NONE`),
    при этом `k_chunk_mac` инициализируется детерминированным ключом домена для FastCDC-дедупликации.
    """
    if cipher_id not in (CIPHER_NONE, CIPHER_XCHACHA20_POLY1305, CIPHER_AES256_GCM):
        raise ValueError(f"Неподдерживаемый алгоритм шифрования (cipher_id={cipher_id})")

    if not password or cipher_id == CIPHER_NONE:
        zero_mk = b"\x00" * 32
        return KeyHierarchy(
            master_key=zero_mk,
            k_data=_derive_subkey(zero_mk, "reserv-v1-frame-data-encryption-key"),
            k_meta=_derive_subkey(zero_mk, "reserv-v1-master-catalog-encryption-key"),
            k_chunk_mac=_derive_subkey(zero_mk, "reserv-v1-chunk-dedup-keyed-blake3-mac"),
            kdf_id=KDF_NONE,
            cipher_id=CIPHER_NONE,
            argon2_mem_mib=0,
            argon2_iters=0,
            argon2_lanes=0,
            kdf_salt=b"\x00" * 20,
            wrapped_master_key=b"\x00" * 48,
        )

    mem_mib = 16 if fast_kdf else 64
    iters = 2 if fast_kdf else 3
    lanes = 2 if fast_kdf else 4
    params = Argon2Params(mem_cost_kib=mem_mib * 1024, time_cost=iters, parallelism=lanes)

    salt = os.urandom(20)
    master_key = os.urandom(32)
    kek_material = derive_kek(password.encode("utf-8"), salt, params)
    k_kek = kek_material[:32]

    wrap_nonce12 = blake3.blake3(salt).digest()[:12]
    wrapped_48 = ChaCha20Poly1305(k_kek).encrypt(wrap_nonce12, master_key, salt)
    assert len(wrapped_48) == 48

    return KeyHierarchy(
        master_key=master_key,
        k_data=_derive_subkey(master_key, "reserv-v1-frame-data-encryption-key"),
        k_meta=_derive_subkey(master_key, "reserv-v1-master-catalog-encryption-key"),
        k_chunk_mac=_derive_subkey(master_key, "reserv-v1-chunk-dedup-keyed-blake3-mac"),
        kdf_id=KDF_ARGON2ID,
        cipher_id=cipher_id,
        argon2_mem_mib=mem_mib,
        argon2_iters=iters,
        argon2_lanes=lanes,
        kdf_salt=salt,
        wrapped_master_key=wrapped_48,
    )


def unlock_key_hierarchy(
    cipher_id: int,
    kdf_id: int,
    kdf_salt: bytes,
    argon2_mem_mib: int,
    argon2_iters: int,
    argon2_lanes: int,
    wrapped_master_key: bytes,
    password: Optional[str] = None,
) -> KeyHierarchy:
    if cipher_id not in (CIPHER_NONE, CIPHER_XCHACHA20_POLY1305, CIPHER_AES256_GCM):
        raise ValueError(f"Неподдерживаемый алгоритм шифрования в заголовке (cipher_id={cipher_id})")
    if cipher_id == CIPHER_NONE or kdf_id == KDF_NONE:
        zero_mk = b"\x00" * 32
        return KeyHierarchy(
            master_key=zero_mk,
            k_data=_derive_subkey(zero_mk, "reserv-v1-frame-data-encryption-key"),
            k_meta=_derive_subkey(zero_mk, "reserv-v1-master-catalog-encryption-key"),
            k_chunk_mac=_derive_subkey(zero_mk, "reserv-v1-chunk-dedup-keyed-blake3-mac"),
            kdf_id=KDF_NONE,
            cipher_id=CIPHER_NONE,
        )

    if not password:
        raise ValueError("Архив защищен паролем (Argon2id + AEAD): необходимо указать пароль!")

    params = Argon2Params(
        mem_cost_kib=max(8192, argon2_mem_mib * 1024),
        time_cost=max(1, argon2_iters),
        parallelism=max(1, argon2_lanes),
    )
    kek_material = derive_kek(password.encode("utf-8"), kdf_salt, params)
    k_kek = kek_material[:32]
    wrap_nonce12 = blake3.blake3(kdf_salt).digest()[:12]
    try:
        master_key = ChaCha20Poly1305(k_kek).decrypt(wrap_nonce12, wrapped_master_key, kdf_salt)
    except Exception as exc:
        raise ValueError("Неверный пароль архива или поврежден заголовок ключей!") from exc

    return KeyHierarchy(
        master_key=master_key,
        k_data=_derive_subkey(master_key, "reserv-v1-frame-data-encryption-key"),
        k_meta=_derive_subkey(master_key, "reserv-v1-master-catalog-encryption-key"),
        k_chunk_mac=_derive_subkey(master_key, "reserv-v1-chunk-dedup-keyed-blake3-mac"),
        kdf_id=kdf_id,
        cipher_id=cipher_id,
        argon2_mem_mib=argon2_mem_mib,
        argon2_iters=argon2_iters,
        argon2_lanes=argon2_lanes,
        kdf_salt=kdf_salt,
        wrapped_master_key=wrapped_master_key,
    )


def encrypt_frame_payload(
    cipher_id: int,
    k_data: bytes,
    frame_id: int,
    plaintext: bytes,
    aad_34: bytes,
) -> Tuple[bytes, bytes, bytes]:
    """
    Шифрует сжатый Solid Frame ПОСЛЕ стадии сжатия (Compress-then-Encrypt).
    Возвращает `(ciphertext, nonce_24b, tag_16b)`.
    При `cipher_id == CIPHER_NONE` вычисляет 16-байтовый BLAKE3-MAC в `tag_16b`.
    """
    if len(aad_34) != 34:
        raise ValueError(f"AAD должен быть строго 34 байта, получено {len(aad_34)}")

    if cipher_id == CIPHER_NONE:
        mac16 = blake3.blake3(aad_34 + plaintext).digest()[:16]
        return plaintext, b"\x00" * 24, mac16

    if cipher_id == CIPHER_AES256_GCM:
        # NIST SP 800-38D: 96-битный (12-байтный) Nonce в первых 12 байтах, байты 12..24 = 0
        nonce12 = struct.pack("<Q", frame_id) + os.urandom(4)
        nonce24 = nonce12 + (b"\x00" * 12)
        ct_and_tag = AESGCM(k_data).encrypt(nonce12, plaintext, aad_34)
        return ct_and_tag[:-16], nonce24, ct_and_tag[-16:]

    if cipher_id == CIPHER_XCHACHA20_POLY1305:
        # CIPHER_XCHACHA20_POLY1305: используются все 24 байта (192-битный Nonce)
        nonce24 = struct.pack("<Q", frame_id) + os.urandom(16)
        subkey = _hchacha20_subkey(k_data, nonce24[:16])
        ct_and_tag = ChaCha20Poly1305(subkey).encrypt(nonce24[16:24] + b"\x00\x00\x00\x00", plaintext, aad_34)
        return ct_and_tag[:-16], nonce24, ct_and_tag[-16:]

    raise ValueError(f"Неподдерживаемый алгоритм шифрования (cipher_id={cipher_id})")


def decrypt_frame_payload(
    cipher_id: int,
    k_data: bytes,
    nonce_24: bytes,
    ciphertext: bytes,
    tag_16: bytes,
    aad_34: bytes,
) -> bytes:
    if len(aad_34) != 34:
        raise ValueError(f"AAD должен быть строго 34 байта, получено {len(aad_34)}")

    if cipher_id == CIPHER_NONE:
        expected_mac16 = blake3.blake3(aad_34 + ciphertext).digest()[:16]
        if not hmac.compare_digest(expected_mac16, tag_16):
            raise ValueError("Повреждены данные незашифрованного фрейма (BLAKE3-MAC mismatch)!")
        return ciphertext

    if cipher_id not in (CIPHER_AES256_GCM, CIPHER_XCHACHA20_POLY1305):
        raise ValueError(f"Неподдерживаемый алгоритм шифрования (cipher_id={cipher_id})")

    try:
        if cipher_id == CIPHER_AES256_GCM:
            nonce12 = nonce_24[:12]
            return AESGCM(k_data).decrypt(nonce12, ciphertext + tag_16, aad_34)

        subkey = _hchacha20_subkey(k_data, nonce_24[:16])
        return ChaCha20Poly1305(subkey).decrypt(
            nonce_24[16:24] + b"\x00\x00\x00\x00",
            ciphertext + tag_16,
            aad_34,
        )
    except Exception as exc:
        raise ValueError("Ошибка проверки подлинности AEAD-фрейма (подмена данных или неверный ключ)!") from exc
