# 01. Системная архитектура и обоснование технологического стека

## 1. Выбор технологического стека (Приоритет: качество кода, оптимизация, максимальная производительность)

Задача экстремального сжатия разнородных данных с рекурсивным разбором контейнеров, криптографией, непрерывным мониторингом файловой системы и жестким контролем загрузки CPU (`< 50%`) требует системного языка программирования без пауз сборщика мусора (GC), с прямой поддержкой SIMD-инструкций (`AVX2`, `AVX-512`, `NEON`), предсказуемым потреблением памяти и безопасной многопоточностью.

### 1.1. Выбранный стек: **Rust (Core Engine & Daemon) + C/C++ FFI (Эталонные кодеки) + Tauri v2 & Axum (Гибрид Desktop `.exe` + Web Panel) + React/TypeScript**

| Слой системы | Технология / Библиотеки | Инженерное обоснование выбора |
| :--- | :--- | :--- |
| **Ядро сжатия, анализатор и планировщик (Core Engine)** | **Rust (Edition 2024, MSRV 1.82+)** | Безопасность памяти без GC, нулевая стоимость абстракций (zero-cost abstractions), строгая система типов, бесшовная интеграция с C/C++ кодеками через FFI, нативная компиляция в единый оптимизированный `.exe` / бинарный файл (`LTO = "fat"`, `codegen-units = 1`, `target-cpu = native`). |
| **Пул алгоритмов сжатия и препроцессоров** | `zstd-sys` (Zstd 1.5+), `liblzma` (LZMA2 + BCJ2/Delta), `brotli`, `lz4_flex`, `libbsc-sys` (BWT+QLFC), `libjxl-sys` (Lossless JPEG Transcoding), `libwebp-sys` (VP8L), `flac` / `wavpack`, встроенный движок `ZPAQ / Kanzi` + кастомный модуль `Reflate` на Rust | Сочетание самых быстрых и плотных в мире эталонных реализаций кодеков с кастомными Rust-препроцессорами (`WRT`, `Columnar Split`, `FastCDC`, `Reflate`). |
| **ML-маршрутизатор и экстрактор признаков** | **Pure-Rust GBDT Scorer** (`treelite` / встроенный ансамбль решающих деревьев с весами в `const`-таблицах) + SIMD-экстрактор признаков (`std::simd` / `wide`) | Нулевые внешние зависимости (не нужен Python или тяжелый C++ рантайм), время инференса модели на 24 признаках составляет **< 15 микросекунд**, вес модели в бинарнике — ~180 КБ. |
| **Криптография и хэширование** | `argon2` (Argon2id), `chacha20poly1305` (XChaCha20-Poly1305), `aes-gcm` (AES-256-GCM с аппаратным AES-NI), `blake3` (SIMD-хэширование до 6 ГБ/с), `zeroize` | Защита паролем промышленного класса, гарантированное затирание ключей в RAM (`ZeroizeOnDrop`), сверхбыстрая проверка целостности при распаковке. |
| **Хранение состояния задач и индекса Live-сжатия** | **SQLite 3 в режиме WAL (`rusqlite` + `r2d2`)** + `redb` для быстрых таблиц дедупликации чанков | Транзакционная надежность (ACID) при внезапном выключении питания или прерывании задачи пользователем; хранение дерева папок, таймстемпов изменений и версионных индексов для Live-задач. |
| **Мониторинг ОС (FS Watcher, CPU, User Idle)** | `notify` (`ReadDirectoryChangesW` на Windows / `inotify` на Linux), `sysinfo` + нативные Win32 API (`GetLastInputInfo`, `GetSystemTimes`, `SetThreadPriority`) и Linux API (`/proc/stat`, X11 `XScreenSaverQueryInfo` / Wayland / `logind`) | Точное соблюдение условий Live-задачи: простой пользователя $\ge 15$ минут и загрузка процессора $< 50\%$, с реакцией на пробуждение пользователя за $< 50$ мс. |
| **Интерфейс: Desktop `.exe` + Веб-панель** | **Гибрид Axum (встроенный HTTP/WebSocket сервер) + Tauri v2 + React 19 / TypeScript / Tailwind CSS / Zustand** | Позволяет собирать приложение **одновременно** как нативный `.exe` с окном (через Tauri WebView2) И открывать его как полноценную **Веб-панель в любом браузере** по локальному порту (с живой телеметрией по WebSocket). |

---

## 2. Модульная архитектура системы (Layered Architecture)

```
┌───────────────────────────────────────────────────────────────────────────────┐
│                  PRESENTATION LAYER (UI: Web Panel & Desktop .exe)            │
│  ┌─────────────────┐  ┌──────────────────┐  ┌──────────────┐  ┌────────────┐  │
│  │ Менеджер задач  │  │ Мастер создания  │  │ Навигатор и  │  │ Монитор    │  │
│  │ (CRUD: создать, │  │ (One-Shot сжатие │  │ Распаковщик  │  │ ресурсов и │  │
│  │ переименовать,  │  │  или Live-режим, │  │ (Restore в   │  │ очереди    │  │
│  │ удалить, пауза) │  │  пароль, пути)   │  │ любую папку) │  │ Live-папок │  │
│  └────────┬────────┘  └────────┬─────────┘  └──────┬───────┘  └─────┬──────┘  │
└───────────┼────────────────────┼───────────────────┼────────────────┼─────────┘
            │ REST API (JSON) + WebSocket (Real-time Telemetry & Progress)
┌───────────▼────────────────────▼───────────────────▼────────────────▼─────────┐
│                     APPLICATION & ORCHESTRATION LAYER                         │
│  ┌───────────────────────────────────┐  ┌──────────────────────────────────┐  │
│  │         Task Registry &           │  │     Resource & Idle Governor     │  │
│  │       Lifecycle Controller        │  │  - CPU Monitor (< 50% EMA gate)  │  │
│  │  - CRUD операций над задачами     │  │  - User Input Idle Tracker (15m) │  │
│  │  - Персистентность в SQLite WAL   │  │  - Thread Throttler & Preemptor  │  │
│  └─────────────────┬─────────────────┘  └─────────────────┬────────────────┘  │
│                    │                                      │                   │
│  ┌─────────────────▼─────────────────┐  ┌─────────────────▼────────────────┐  │
│  │   One-Shot Ultra Backup Engine    │  │   Live Incremental Backup Engine │  │
│  │  - Полный обход и анализ данных   │  │  - FS Watcher (Real-time events) │  │
│  │  - Сборка Solid-блоков            │  │  - Cold-First Subtree Queue      │  │
│  │  - Атомарная финализация архива   │  │  - Инкрементальный компактор     │  │
│  └─────────────────┬─────────────────┘  └─────────────────┬────────────────┘  │
└────────────────────┼──────────────────────────────────────┼───────────────────┘
                     │                                      │
┌────────────────────▼──────────────────────────────────────▼───────────────────┐
│                   INTELLIGENT COMPRESSION & RESTORE CORE                      │
│  ┌─────────────────────────┐  ┌────────────────────┐  ┌────────────────────┐  │
│  │ Data Analyzer & ML      │  │ Recursive Container│  │ Restore & Bit-Exact│  │
│  │ Pipeline Router         │  │ Deconstructor      │  │ Verifier Engine    │  │
│  │ - 24-признаковый скан   │  │ - ZIP/DOCX/JAR/PDF │  │ - Обратный проход  │  │
│  │ - GBDT модель + правила │  │ - Reflate Recipe   │  │   цепочки (DAG^-1) │  │
│  │ - Solid-кластеризация   │  │ - Рекурсия до L8   │  │ - BLAKE3 контроль  │  │
│  └────────────┬────────────┘  └─────────┬──────────┘  └─────────▲──────────┘  │
│               ▼                         ▼                       │             │
│  ┌──────────────────────────────────────────────────────────────┴──────────┐  │
│  │                Multi-Stage Compression DAG Execution Engine             │  │
│  │  [FastCDC Dedup] <-> [Pre-filters: WRT / Columnar / BCJ2 / PNG / RIFF]  │  │
│  │                  <-> [Codecs: LZMA2 / Zstd-22 / libbsc / JXL / ZPAQ]    │  │
│  │                  <-> [Crypto: Argon2id + XChaCha20-Poly1305 / AES-GCM]  │  │
│  └─────────────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Структура директорий будущего исходного кода проекта (Workspace Layout)

Проект организуется как Cargo Workspace с четким разделением ответственности между крейтами:

```text
reserv/
├── Cargo.toml                        # Корневой манифест Cargo Workspace
├── IMPLEMENTATION_PLAN.md            # Главный сводный план разработки
├── VERIFICATION_REPORT.md            # Отчет о верификации архитектуры и плана
├── compression_research/             # Отдельная папка с исследованием алгоритмов сжатия
│   ├── 00_INDEX.md
│   ├── 01_FUNDAMENTAL_ALGORITHMS_AND_BENCHMARKS.md
│   ├── 02_DATA_TYPE_SPECIFIC_COMPRESSION.md
│   ├── 03_NESTED_ARCHIVES_AND_BIT_EXACT_RECONSTRUCTION.md
│   └── 04_COMPRESSION_CHAINS_AND_ML_ROUTER.md
├── docs/
│   └── plan/                         # Детальная документация по модулям реализации
│       ├── 01_SYSTEM_ARCHITECTURE_AND_TECH_STACK.md
│       ├── 02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md
│       ├── 03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md
│       ├── 04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md
│       ├── 05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md
│       └── 06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md
├── crates/
│   ├── reserv-format/                # Спецификация бинарного контейнера .rsvx, заголовки, сериализация
│   ├── reserv-crypto/                # Argon2id, XChaCha20-Poly1305, AES-256-GCM, BLAKE3 Merkle
│   ├── reserv-analyzer/              # Извлечение 24 признаков (SIMD), GBDT ML-модель, выбор цепочки
│   ├── reserv-prefilters/            # WRT, Columnar Split, BCJ2, ARM64, Byte-Shuffle, PNG/RIFF
│   ├── reserv-reflate/               # Рекурсивный разбор ZIP/DOCX/GZ/PDF и побитовая реконструкция
│   ├── reserv-codecs/                # Обертки и пулы над LZMA2, Zstd-22, Brotli-11, libbsc, JXL, ZPAQ
│   ├── reserv-engine/                # Исполнитель графа сжатия (DAG) и движок распаковки (Restore)
│   ├── reserv-live/                  # FS Watcher, дерево старения папок, Idle/CPU Governor (<50%, 15m)
│   ├── reserv-storage/               # SQLite WAL репозиторий задач, индексов и истории выполнения
│   ├── reserv-server/                # Axum REST + WebSocket API сервер + статика веб-панели
│   └── reserv-app/                   # Точка входа: сборка в единый .exe (Tauri GUI + Daemon + CLI)
└── ui/                               # Фронтенд веб-панели и десктопного окна (React + TS + Tailwind)
```

---

## 4. Управление памятью, потоками и вводом-выводом (Performance & Optimization Design)

Чтобы приложение работало с максимальной производительностью и не вызывало деградации ОС:

1. **Zero-Copy и пулы буферов (Buffer Arena):**
   * Вместо частых аллокаций `Vec<u8>` в куче для каждого файла используется предварительно выделенный кольцевой пул выровненных по 64 байта (для AVX-512) буферов (`AlignedBufferPool`).
   * Крупные файлы ($\ge 16$ МБ) читаются через `mmap` (`memmap2`) с подсказками ядру ОС `MADV_SEQUENTIAL` / `FILE_FLAG_SEQUENTIAL_SCAN`, чтобы не вымывать системный кэш страниц.
2. **Контролируемый пул рабочих потоков (`AdaptiveThreadPool`):**
   * В отличие от стандартного `rayon`, где рабочие потоки жестко загружают все ядра на 100%, наш пул потоков поддерживает **динамическое изменение числа активных воркеров на лету** ($N_{\text{active}} \in [1, N_{\text{cores}}]$) и кооперативные точки приостановки (`Yield Checkpoints`) каждые 64 КБ обработанных данных.
   * Потокам сжатия в ОС выставляется пониженный приоритет планировщика:
     * Windows: `THREAD_PRIORITY_BELOW_NORMAL` / `PROCESS_MODE_BACKGROUND_BEGIN` + I/O приоритет `IoPriorityVeryLow`.
     * Linux: `nice(15)` + `ioprio_set(IOPRIO_CLASS_IDLE)`.
   * Это гарантирует, что даже во время работы компрессора пользовательские и системные процессы имеют абсолютный приоритет доступа к CPU и диску.
