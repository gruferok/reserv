# 02. Спецификация бинарного формата архива `.rsvx` и криптографической защиты

## 1. Требования к формату архива

Для одновременного выполнения всех требований системы формат выходного файла (`.rsvx` — **Reserv Smart Container**) обязан обеспечивать:
1. **Мульти-кодековую гибкость:** каждый Solid-блок внутри одного архива может быть сжат своей собственной цепочкой (DAG) из препроцессоров и кодеков.
2. **Поддержку рекурсивных рецептов (`Reconstruction Recipes`):** хранение инструкций по побитовому (Bit-Exact) воссозданию разобранных `.zip`, `.docx`, `.xlsx`, `.pdf`, `.png`, `.jpg` и др.
3. **Быстрый выборочный доступ (Selective Restore):** возможность извлечь **один конкретный файл** из многогигабайтного архива и положить его в указанную пользователем папку без распаковки всего архива.
4. **Инкрементальную модифицируемость для Live-сжатия:** возможность дозаписывать новые/измененные сжатые блоки по мере обхода папок от старых к новым, мгновенно сохранять контрольную точку (Checkpoint) при появлении активности пользователя и безопасно удалять устаревшие чанки при компакции.
5. **Криптографическую стойкость при установке пароля:** шифрование как самих данных, так и метаданных (имен файлов, структуры папок, размеров) с защитой от брутфорса и подмены блоков.

---

## 2. Физическая структура контейнера `.rsvx`

Контейнер использует архитектуру с **двойным суперблоком (Header + Append-Log Footer Index)**, аналогичную современным транзакционным файловым системам (ZFS / Btrfs), что обеспечивает устойчивость к внезапному прерыванию процесса сжатия:

```
+-----------------------------------------------------------------------+
| 0x0000..0x0080: MAGIC & SUPERBLOCK HEADER (128 байт, #[repr(C)])      |
|  - 0x00..0x08 (8 B) : Magic = b"RSVX\x01\x00\r\n"                     |
|  - 0x08..0x0A (2 B) : Format Version: u16 (Major=1, Minor=0)          |
|  - 0x0A..0x0C (2 B) : Header Size: u16 (= 128)                        |
|  - 0x0C..0x10 (4 B) : Archive Flags: u32 (Bit 0: Encrypted,           |
|                       Bit 1: LiveArchive, Bit 2: ReedSolomonECC,      |
|                       Bit 3: SolidMode)                               |
|  - 0x10..0x20 (16 B): Archive UUID: [u8; 16]                          |
|  - 0x20..0x70 (80 B): KDF & Envelope Key Wrapping Block:              |
|      * 0x20..0x21 (1 B) : KDF Algorithm: u8 (0 = None, 1 = Argon2id)  |
|      * 0x21..0x22 (1 B) : AEAD Cipher: u8 (0 = None,                  |
|                           1 = XChaCha20-Poly1305, 2 = AES-256-GCM)    |
|      * 0x22..0x24 (2 B) : Argon2 Parallelism: u16 (default: 4)        |
|      * 0x24..0x28 (4 B) : Argon2 Memory Cost (KiB): u32 (262144=256M) |
|      * 0x28..0x2C (4 B) : Argon2 Time Cost (Iterations): u32 (def: 4) |
|      * 0x2C..0x40 (20 B): KDF Salt: [u8; 20] (160-bit CSPRNG salt)    |
|      * 0x40..0x60 (32 B): Wrapped Master Key: [u8; 32]                |
|      * 0x60..0x70 (16 B): Master Key AEAD Tag: [u8; 16] (Poly1305/GCM)|
|  - 0x70..0x78 (8 B) : Active Catalog Footer Offset: u64               |
|  - 0x78..0x80 (8 B) : Header CRC64-NVME: u64 (по байтам 0x00..0x78)   |
+-----------------------------------------------------------------------+
| SOLID FRAME #0 (Независимый сжатый и зашифрованный блок данных)       |
|  - SolidFrameHeader (104 байта, #[repr(C)], выровнен по 8 байт):      |
|      * 0x00..0x08 (8 B) : FrameID: u64                                |
|      * 0x08..0x0A (2 B) : ChainRecipeID: u16                          |
|      * 0x0A..0x0C (2 B) : FrameFlags: u16                             |
|      * 0x0C..0x10 (4 B) : AuxRecipeBlobLen: u32                       |
|      * 0x10..0x18 (8 B) : UncompressedSize: u64                       |
|      * 0x18..0x20 (8 B) : CompressedSize: u64                         |
|      * 0x20..0x38 (24 B): AEAD Nonce: [u8; 24]                        |
|      * 0x38..0x48 (16 B): AEAD Auth Tag: [u8; 16] (Poly1305 / GCM)    |
|      * 0x48..0x68 (32 B): Uncompressed Frame BLAKE3: [u8; 32]         |
|  - Payload: Поток, прошедший цепочку Stage_3 -> Stage_4 -> Stage_5    |
+-----------------------------------------------------------------------+
| SOLID FRAME #1 (Например: JPEG XL Lossless кластер фотографий)        |
+-----------------------------------------------------------------------+
| ...                                                                   |
+-----------------------------------------------------------------------+
| SOLID FRAME #N (Например: BCJ2 + LZMA2 кластер исполняемых файлов)    |
+-----------------------------------------------------------------------+
| RECONSTRUCTION RECIPE STORE (Сжатый блок рецептов Reflate/JPEG/PNG)   |
|  - Хранит скелеты заголовков вложенных .zip/.docx/.pdf и дельта-потоки|
+-----------------------------------------------------------------------+
| TRAINED DICTIONARIES BLOCK (Словари Zstd FastCOVER и WRT-таблицы)     |
+-----------------------------------------------------------------------+
| ENCRYPTED & COMPRESSED MASTER CATALOG (Дерево файлов, чанков и версий)|
|  - Сжат алгоритмом Zstd-19 и зашифрован ключом K_meta                 |
|  - Содержит:                                                          |
|      1. FileTree Table (пути, права, mtime/ctime, оригинал BLAKE3)    |
|      2. Chunk Dedup Table (ChunkHash -> FrameID, Offset, Length)      |
|      3. Pipeline DAG Definitions (точное описание цепочки каждого фр.)|
|      4. Nested Archive Virtual Mount Tree (иерархия внутри архивов)   |
|      5. Live Checkpoint Journal (состояние папок для Live-режима)     |
+-----------------------------------------------------------------------+
| COMMIT FOOTER / TAIL SUPERBLOCK (64 байта, #[repr(C)])                |
|  - 0x00..0x08 (8 B) : Catalog Offset: u64                             |
|  - 0x08..0x10 (8 B) : Catalog Compressed Size: u64                    |
|  - 0x10..0x18 (8 B) : Generation Number (TXID): u64                   |
|  - 0x18..0x38 (32 B): Root Merkle BLAKE3 Hash of Catalog: [u8; 32]    |
|  - 0x38..0x40 (8 B) : Tail Magic = b"RSVXEND!" (8 байт)               |
+-----------------------------------------------------------------------+
```

---

## 3. Спецификация графа рецепта сжатия (Pipeline Recipe Descriptor)

Чтобы распаковщик **всегда** знал, как именно и в каком порядке декодировать каждый `Solid Frame` и каждый файл, в каталоге хранится сериализованный дескриптор цепочки `PipelineRecipe`:

```rust
/// Дескриптор цепочки преобразований для Solid Frame
pub struct PipelineRecipe {
    pub recipe_id: u16,
    /// Упорядоченный список стадий от сырых данных к сжатому потоку.
    /// При распаковке выполняется строго в обратном порядке: stages.iter().rev()
    pub stages: Vec<TransformStage>,
}

pub enum TransformStage {
    /// 1. Дедупликация и нарезка Content-Defined Chunking
    FastCdc { min_size: u32, avg_size: u32, max_size: u32 },

    /// 2. Обратимые препроцессоры (Pre-filters)
    Utf8Compact,
    WordReplacingTransform { dict_id: u32 },
    ColumnarSplit { schema_id: u32 },
    BcjX86,
    Bcj2FourStream { call_codec: Box<TransformStage>, jmp_codec: Box<TransformStage> },
    Arm64BranchFilter,
    RiscVBranchFilter,
    WasmLebNorm,
    ZeroRunSuppression,
    BytePlaneShuffle { element_bytes: u8 },
    DeltaFilter { stride: u8 },
    PngUnfilterAndYcGCoR,
    RiffPcmMidSideDecorrelate { channels: u8, bits_per_sample: u8 },

    /// 3. Рекурсивная реконструкция контейнеров (Bit-Exact Container Unpack)
    ReflateContainer {
        container_type: ContainerKind, // Zip, Gzip, Docx, Xlsx, Jar, Pdf, Png
        skeleton_blob_id: u64,         // Ссылка на заголовки и структуру в Recipe Store
        penalty_stream_id: u64,        // Ссылка на микро-дельту LZ77/Huffman решений
    },

    /// 4. Основные энтропийные и контекстные кодеки
    Lz4Fast,
    Rolz { dict_size_mb: u16, context_order: u8 },
    Zstd { level: i32, window_log: u8, dict_id: Option<u32> },
    Brotli { quality: u8, lgwin: u8 },
    Lzma2 { dict_size: u32, lc: u8, lp: u8, pb: u8, nice_len: u16 },
    BscBwt { block_size_mb: u16, qlfc_mode: u8 },
    JpegXlLosslessRecompress { reconstruction_box_id: u64 },
    WebpLosslessRaster,
    FlacLpc { lpc_order: u8 },
    ZpaqContextMix { method_level: u8 },
    RawPassthrough,
}
```

---

## 4. Схема криптографической защиты (При задании пароля архиву)

Если пользователь задает пароль при создании задачи (One-Shot или Live):

1. **Вывод ключей (Key Derivation Function — Argon2id):**
   * Из пароля пользователя $P$ и случайной 160-битной соли $S \in \mathbb{B}^{20}$ (генерируемой через CSPRNG ОС, что превышает минимальный порог 128 бит стандарта RFC 9106) вырабатывается 512-битный корневой материал:
     $$\text{Argon2id}(P, S, m=256\text{ MiB}, t=4, p=4) \to K_{\text{KEK}} \parallel K_{\text{auth}}$$
2. **Иерархия ключей (Key Wrapping — Envelope Encryption):**
   * Архив шифруется случайным 256-битным мастер-ключом $K_{\text{master}}$, который сам зашифрован (обернут) ключом $K_{\text{KEK}}$ через `XChaCha20-Poly1305` (при этом 192-битный Nonce обертки детерминированно выводится как $\text{BLAKE3}(\text{ArchiveUUID} \parallel S)[0..24]$, поэтому в заголовке хранятся ровно 32 байта `Wrapped Master Key` и 16 байт `Master Key AEAD Tag`).
   * Из $K_{\text{master}}$ через `BLAKE3-KDF` выводятся подключи:
     * $K_{\text{data}}$ — для шифрования `Solid Frames`;
     * $K_{\text{meta}}$ — для шифрования `Master Catalog` (имена файлов, размеры, дерево директорий скрыты от посторонних);
     * $K_{\text{chunk\_mac}}$ — ключ для `Keyed-BLAKE3` при вычислении хэшей дедупликации (защищает от атак подтверждения наличия файла — Convergent Encryption Leakage).
   * **Преимущество Envelope-схемы:** пользователь может мгновенно сменить пароль архива за 0.1 секунды без перешифровки гигабайтов данных — достаточно перешифровать 32-байтный $K_{\text{master}}$ в заголовке!
3. **Шифрование данных Только ПОСЛЕ сжатия (`Compress-then-Encrypt`):**
   * Шифрование всегда является **последней стадией (`Stage 5`)** после завершения сжатия, так как шифротекст обладает максимальной энтропией ($H_0 \approx 8.0$) и не поддается сжатию.
   * Каждый `Solid Frame` шифруется независимо:
     * При выборе `XChaCha20-Poly1305` (`aead_cipher = 1`) используются все 24 байта поля `aead_nonce: [u8; 24]` (192-битный Nonce) и 16-байтный `Poly1305` тег в поле `aead_auth_tag: [u8; 16]`.
     * При выборе `AES-256-GCM` (`aead_cipher = 2`, аппаратное ускорение `AES-NI + PCLMULQDQ`) в соответствии с NIST SP 800-38D используется 96-битный (12-байтный) Nonce в первых 12 байтах `aead_nonce[0..12]` (`FrameID_LE (8 B) || CSPRNG_Salt (4 B)`), а байты `aead_nonce[12..24]` заполняются нулями.
     * Для каждого зашифрованного фрейма формируется единый 34-байтный блок ассоциированных данных `AAD = ArchiveUUID (16 B) || FrameID_LE (8 B) || ChainRecipeID_LE (2 B) || UncompressedSize_LE (8 B)`, защищающий от подмены и перестановки фреймов.
     * Если задача создана **без пароля** (`kdf_algorithm = 0`, `aead_cipher = 0`), поля `kdf_salt`, `wrapped_master_key`, `master_key_aead_tag`, `aead_nonce` и `aead_auth_tag` заполняются нулями (`0x00`), а целостность каждого фрейма и каталога верифицируется по `Uncompressed Frame BLAKE3` и `Root Merkle BLAKE3`.
     * Это позволяет проверять подлинность и расшифровывать любой отдельный блок за $O(1)$ при выборочной распаковке одного файла.
