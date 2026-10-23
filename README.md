# Reserv — Система интеллектуального резервного копирования и экстремального сжатия данных

Репозиторий содержит полный детальный архитектурный и пошаговый план разработки приложения **Reserv**, а также выделенное инженерное исследование современных алгоритмов максимального сжатия данных всех типов (строго без потерь — **Strict Bit-Exact Lossless**) и отчет о верификации.

---

## Структура документации в проекте

### 1. Главный план и отчет о верификации
* **[IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md)** — **Главный сводный план приложения и его реализации по пунктам.**
* **[VERIFICATION_REPORT.md](./VERIFICATION_REPORT.md)** — **Отчет о верификации всего написанного** (матрица трассируемости требований ТЗ, проверка бинарных заголовков `.rsvx`, доказательство побитовой обратимости вложенных архивов и симуляция Live-планировщика на 20 папках).

### 2. Отдельная папка исследования алгоритмов сжатия: [`compression_research/`](./compression_research/00_INDEX.md)
* **[00_INDEX.md](./compression_research/00_INDEX.md)** — Оглавление и ключевые выводы исследования.
* **[01_FUNDAMENTAL_ALGORITHMS_AND_BENCHMARKS.md](./compression_research/01_FUNDAMENTAL_ALGORITHMS_AND_BENCHMARKS.md)** — Анализ фундаментальных алгоритмов (`LZ4`, `Deflate`, `Zstd-22 Ultra`, `Brotli-11`, `LZMA2`, `BWT/libbsc`, `PPMd`, `ZPAQ`, `Kanzi TPAQ`, `CMIX`) и сравнительные бенчмарки.
* **[02_DATA_TYPE_SPECIFIC_COMPRESSION.md](./compression_research/02_DATA_TYPE_SPECIFIC_COMPRESSION.md)** — Специализированные алгоритмы и препроцессоры по типам данных (текст/код `WRT`, таблицы/логи `Columnar Split`, фото `JPEG XL Lossless DCT Recompression`, графика `PNG Reflate + VP8L`, аудио `WAV/FLAC LPC-32`, видео `MP4/MKV`, бинарники `BCJ2 4-stream`, базы данных `SQLite/FastCDC`).
* **[03_NESTED_ARCHIVES_AND_BIT_EXACT_RECONSTRUCTION.md](./compression_research/03_NESTED_ARCHIVES_AND_BIT_EXACT_RECONSTRUCTION.md)** — Рекурсивное сжатие вложенных архивов (`.zip`, `.docx`, `.xlsx`, `.pptx`, `.jar`, `.apk`, `.tar.gz`, `.pdf`) по технологии **Reflate Reconstruction Recipe** с гарантией 100% побитового возврата к исходному файлу при распаковке.
* **[04_COMPRESSION_CHAINS_AND_ML_ROUTER.md](./compression_research/04_COMPRESSION_CHAINS_AND_ML_ROUTER.md)** — Каталог из 12 цепочек сжатия (DAG), 24 признака анализатора данных, ML-маршрутизатор (`GBDT Decision Forest + Rule Guard`) и алгоритм кластеризации `Solid-блоков`.

### 3. Модульные технические спецификации плана: [`docs/plan/`](./docs/plan/)
* **[01_SYSTEM_ARCHITECTURE_AND_TECH_STACK.md](./docs/plan/01_SYSTEM_ARCHITECTURE_AND_TECH_STACK.md)** — Архитектура системы и обоснование стека (`Rust + C/C++ FFI + Tauri v2 + Axum + React/TypeScript + SQLite WAL`).
* **[02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md](./docs/plan/02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md)** — Спецификация бинарного контейнера `.rsvx`, графов рецептов и криптографии (`Argon2id + XChaCha20-Poly1305 / AES-256-GCM`).
* **[03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md](./docs/plan/03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md)** — Реализация Задачи Типа 1 (разовое максимальное сжатие) и Движка Распаковки (`RestoreEngine`) с возвратом любого файла или вложенного архива к исходному состоянию в указанной папке.
* **[04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md](./docs/plan/04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md)** — Реализация Задачи Типа 2 (Live-сжатие): контроль условий `CPU < 50%` и `Idle >= 15 минут`, дерево старения 20+ папок и обход от самых старых изменений к актуальным.
* **[05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md](./docs/plan/05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md)** — Спецификация интерфейса (Веб-панель + `.exe`), CRUD-операций над задачами, мастера восстановления и REST/WebSocket API.
* **[06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md](./docs/plan/06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md)** — Пошаговый план написания кода по этапам, крейтам, структурам данных и тестам.

---

## Запуск автоматической верификации плана

```bash
python3 scripts/verify_documentation.py
```

---

## Реализованное приложение RESERV (`reserv_core/`, `native/`, `ui/`, `bin/reserv`)

В соответствии с пошаговым планом в репозитории реализованы и протестированы все модули системы:
* **`native/reserv_native.cpp` (`bin/libreserv_native.so`)** — Нативное ядро C++20 (`-O3 -march=native`): аппаратно-ускоренный `CRC64-NVME`, `FastCDC`, векторизованный экстрактор 24 признаков + 64-битный `SimHash`, а также строго биективные препроцессоры `BCJ x86 (+5/-5)`, `ARM64 BL`, `RISC-V JAL`, `BytePlaneShuffle`, `Delta`, `Mid-Side PCM16 Lifting`, `YCgCo-R Lifting` и `BWT + MTF`.
* **`reserv_core/format_spec.py` и `reserv_core/crypto.py`** — Бинарный контейнер `.rsvx` (`SuperblockHeader` = 128 Б, `SolidFrameHeader` = 104 Б с 34-байтным `AAD`, `TailSuperblock` = 64 Б с 256-битным корнем дерева Меркла `BLAKE3`) и иерархия ключей `Argon2id` (соль 20 байт) + `XChaCha20-Poly1305` / `AES-256-GCM`.
* **`reserv_core/prefilters.py` и `reserv_core/codecs.py`** — Обратимые доменные префильтры (`Utf8Compact`, `WRT`, `ColumnarSplit` для CSV/TSV/NDJSON, `BCJ2 4-Stream`, `ZeroRun`, `PngUnfilterAndYcGCoR`, `RiffPcmMidSideDecorrelate`), все 12 эталонных цепочек сжатия (`CHAIN_01 .. CHAIN_12`) и защита `Zero-Inflation Guard`.
* **`reserv_core/reflate.py`** — Рекурсивный деконструктор и побитовый реконструктор вложенных архивов (`.zip`, `.docx`, `.xlsx`, `.pptx`, `.jar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.pdf` до глубины 8) с поддержкой прямого извлечения внутренних файлов.
* **`reserv_core/analyzer.py` и `reserv_core/engine.py`** — 24-признаковый анализатор (`RuleGuard + GBDT Decision Forest + Micro-Trial`), кластеризатор `SimilaritySolidClusterer`, координатор максимального сжатия (Вариант 1) и движок побитовой распаковки (`RestoreCoordinator` с `Zip-Slip Guard` и `Self-Inclusion Guard`).
* **`reserv_core/live_engine.py`** — Движок «Живого сжатия» (Вариант 2) с регулятором `ResourceAndIdleGovernor` (`CPU < 50%` И `Idle >= 15 минут`, вытеснение `< 50 мс`) и динамической очередью папок `ColdFirstPriorityQueue` (обход 20+ папок и подпапок от самых старых изменений к свежим с перестроением за $O(\log |\mathcal{D}|)$).
* **`reserv_core/server.py`, `ui/index.html` и `bin/reserv`** — Веб-панель управления задачами, REST/WebSocket демон и CLI-интерфейс.

### Запуск тестов и веб-панели

```bash
pytest -v tests/test_reserv_e2e.py
./bin/reserv serve --host 0.0.0.0 --port 8000
```

`bin/reserv` разрешает путь к checkout относительно расположения самого скрипта (в том числе при запуске через symlink), поэтому команду можно вызывать из любого рабочего каталога. Пути, переданные CLI-командам, как обычно, разрешаются относительно текущего каталога запуска; для REST API используйте абсолютные пути либо пути относительно каталога процесса сервера. Служебная БД и demo-workspace по умолчанию привязаны к `workspace_data/` внутри checkout; при необходимости для записи в отдельное доступное место задайте `RESERV_DATA_DIR` (абсолютный путь или относительный к корню checkout). UI и нативная библиотека ищутся относительно файлов проекта, не `cwd`.

