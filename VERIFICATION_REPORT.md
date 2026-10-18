# Отчет о верификации проектного плана и исследования алгоритмов сжатия (Pass #1 .. Pass #5 Zero-Defect Audit)

В соответствии с требованием ТЗ и запросами на **итеративную верификацию до полного отсутствия замечаний** проведены 5 последовательных проходов аудита всех 14 документов проекта:
* Главного сводного плана (`IMPLEMENTATION_PLAN.md`) и 6 модульных спецификаций в `docs/plan/`.
* Отдельной папки исследования сжатия (`compression_research/` — 5 документов).
* Автоматизированного скрипта глубокой верификации `scripts/verify_documentation.py`, напрямую парсящего таблицы смещений, проверяющего биективность математических формул, арифметику таблиц бенчмарков и симулирующего граничные режимы планировщика.

---

## 1. Сводка исправлений второго прохода верификации (Pass #2 Audit Findings & Fixes)

| # | Узел / Файл | Обнаруженная неточность в Pass #2 | Внесенное исправление и верификация |
| :- | :--- | :--- | :--- |
| **1** | `docs/plan/02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md` (`SuperblockHeader`) | В диаграмме первой ревизии поле `Wrapped Master Key Verifier + Nonce` имело размер `[u8; 19]`, чего физически недостаточно для хранения 32-байтного обернутого `MasterKey` и 16-байтного тега аутентификации `Poly1305/GCM` (требуется $32 + 16 = 48$ байт), а сумма полей блока составляла 110 байт вместо 128 байт. | Проведена точная побайтовая разметка со смещениями `0x00..0x80` (ровно **128 байт**, `#[repr(C)]` с естественным выравниванием всех полей `u16/u32/u64` без скрытого паддинга компилятора): `KDF Salt [u8; 20]` (160 бит) + `Wrapped Master Key [u8; 32]` + `Master Key AEAD Tag [u8; 16]`. |
| **2** | `docs/plan/02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md` (`SolidFrameHeader`) | В заголовке `SolidFrameHeader` не были разделены 32-байтный хэш `BLAKE3` несжатых данных и 16-байтный криптографический тег аутентификации `AEAD Auth Tag` (`Poly1305 / AES-GCM`). | Зафиксирована строгая `#[repr(C)]` структура `SolidFrameHeader` размером ровно **104 байта** (`0x00..0x68`, кратно 8 байтам), содержащая и `AEAD Nonce [u8; 24]`, и `AEAD Auth Tag [u8; 16]`, и `Uncompressed Frame BLAKE3 [u8; 32]`. |
| **3** | `docs/plan/02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md` vs `compression_research/04_COMPRESSION_CHAINS_AND_ML_ROUTER.md` | В каталоге цепочек (`CHAIN_02`, `CHAIN_05`, `CHAIN_09`) использовались стадии `ROLZ`, `RISC-V Branch Filter`, `WASM LEB-Norm` и `Zero-Run Suppression`, которые отсутствовали как явные варианты в `enum TransformStage` спецификации формата. | В `enum TransformStage` добавлены все 4 недостающих варианта (`Rolz`, `RiscVBranchFilter`, `WasmLebNorm`, `ZeroRunSuppression`). Все **26 стадий** и **12 цепочек** и **24 признака ($f_1 \dots f_{24}$)** имеют 100% взаимно-однозначное соответствие. |
| **4** | `docs/plan/04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md` (Формула потоков при `CPU < 50%`) | Формула $N_{\text{workers}} = \lfloor N_{\text{cores}} \times (0.45 - \text{CPU}_{\text{ext}}) \rfloor$ на 2-ядерных и 4-ядерных процессорах при внешней нагрузке $25\%$ давала $\lfloor 2 \times 0.20 \rfloor = 0$ потоков — то есть вызывала **тупик (deadlock)** при соблюдении условия `CPU < 50%`. | Формула исправлена на $N_{\text{workers}} = \max(1, \lfloor N_{\text{cores}} \times (0.45 - \text{CPU}_{\text{ext}}) \rfloor)$ при $\text{CPU}_{\text{ext}} < 0.45$ в сочетании с ядерным лимитированием скорости потока (`JobObjectCpuRateControl` / `cgroups cpu.max` / `Duty-Cycle Pacing`). |
| **5** | `docs/plan/04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md` (Таймер 15 минут простоя в Windows) | В Win32 API структура `LASTINPUTINFO.dwTime` является **32-битным `DWORD`** (переполняется каждые $2^{32}\text{ мс} \approx 49.71\text{ суток}$). Прямое вычитание `dwTime` из 64-битного `GetTickCount64()` при аптайме ПК $> 49.7$ дней приводило бы к ложному срабатыванию простоя. | Введена 32-битная модульная разность `u32::wrapping_sub(GetTickCount(), lii.dwTime)` в связке с монотонным 64-битным аккумулятором `std::time::Instant`. |
| **6** | `docs/plan/03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md` и `04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md` | Не была описана защита от гонок чтения (TOCTOU) и бесконечных циклов симлинков, а `subtree_max_mtime` не была явно ограничена `DIRTY`-файлами. | Добавлены `Cycle Guard` по `(dev, inode)` и `TOCTOU Guard` со сверкой `(mtime, size)` до и после чтения файла; формулы `own_max_mtime(u)` и `subtree_max_mtime(u)` уточнены строго по `dirty_files(u)` / `dirty_children(u)`. |

---

## 2. Сводка исправлений третьего прохода верификации (Pass #3 Deep Mathematical & Cross-File Audit)

В ходе третьего прохода были проверены все математические формулы препроцессоров на строгую побитовую биективность (`Bit-Exact Bijectivity`), сигнатуры функций между всеми файлами плана и граничные случаи файловой системы:

| # | Узел / Файл | Обнаруженная тонкость в Pass #3 | Внесенное исправление и математическое доказательство |
| :- | :--- | :--- | :--- |
| **1** | `compression_research/02_DATA_TYPE_SPECIFIC_COMPRESSION.md` (Декорреляция стереоаудио `Mid-Side`) | В формуле `M = (L + R) / 2, S = L - R` при целочисленном делении `/` в C/Rust (округление к нулю) возникает **потеря младшего бита (коллизия)** на отрицательных нечетных суммах: для $(L=0, R=1)$ и $(L=-1, R=0)$ обычное деление `/` дает одинаковый результат $(M=0, S=-1)$, нарушая требование `Strict Bit-Exact Lossless`! | Заменено на каноническую лифтинг-схему на арифметических сдвигах вправо ($\gg 1 = \lfloor x/2 \rfloor$):<br>**Прямое:** $S = L - R, \quad M = R + (S \gg 1)$<br>**Обратное:** $R = M - (S \gg 1), \quad L = R + S$.<br>Проверено автотестом на 121 паре граничных 16-битных PCM отсчетов (включая $(0,1)$ и $(-1,0)$) — 0 коллизий, 100% биекция. |
| **2** | `compression_research/02_DATA_TYPE_SPECIFIC_COMPRESSION.md` (Цветовое преобразование `YCgCo-R`) | Запись $Y = \lfloor (R + 2G + B)/4 \rfloor$ без промежуточного лифтинг-шага $t = B + (C_o \gg 1)$ не показывает точного целочисленного обратного восстановления при нечетных $C_o$. | Записана полная 4-шаговая лифтинг-схема `YCgCo-R` (Прямая: $C_o = R - B, \; t = B + (C_o \gg 1), \; C_g = G - t, \; Y = t + (C_g \gg 1)$ и Обратная: $t = Y - (C_g \gg 1), \; G = C_g + t, \; B = t - (C_o \gg 1), \; R = B + C_o$). Проверено автотестом на 1 728 RGB-векторах — 100% побитовая обратимость. |
| **3** | `compression_research/02_DATA_TYPE_SPECIFIC_COMPRESSION.md` vs `03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md` (Формула `BCJ x86`) | В `03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md` обратная формула `BCJ` учитывала длину 5-байтовой инструкции `E8/E9` (`rel32 = abs - pos - 5`), тогда как в `02_DATA_TYPE_SPECIFIC_COMPRESSION.md` на строке 114 было написано `target_address = rel_offset + current_pos` (без `+ 5`). | Приведено к единому виду во всех документах: прямое преобразование `target_address = rel_offset + current_pos + 5`, обратное `rel_offset = target_address - current_pos - 5`. |
| **4** | Междокументная консистентность размера соли `Argon2id` (`02_CONTAINER_FORMAT...`, `06_STEP_BY_STEP...`, `IMPLEMENTATION_PLAN.md`) | После уточнения `SuperblockHeader` (где поле `kdf_salt` имеет размер `[u8; 20]` = 160 бит) в `06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md` в сигнатуре функции `derive_kek` оставался старый тип `salt: &[u8; 32]`, а в текстовом описании — «256-битная соль». | Во всех файлах проекта (`02_CONTAINER_FORMAT`, `06_STEP_BY_STEP`, `IMPLEMENTATION_PLAN.md`) тип соли синхронизирован как `salt: &[u8; 20]` (160 бит CSPRNG, что превышает 128-битный минимум RFC 9106), а также описан детерминированный вывод Nonce обертки `MasterKey` через `BLAKE3(ArchiveUUID || Salt)[0..24]`. |
| **5** | `docs/plan/02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md` (Различие Nonce у `XChaCha20-Poly1305` и `AES-256-GCM`) | Поле `aead_nonce` в `SolidFrameHeader` имеет размер 24 байта (192 бита — нативно для `XChaCha20`), однако стандартный `AES-256-GCM` (NIST SP 800-38D и крейт `aes-gcm`) принимает 12-байтный (96-битный) Nonce. | Явно специфицировано: для `XChaCha20-Poly1305` используются все 24 байта `aead_nonce[0..24]`, а для `AES-256-GCM` используется 96-битный Nonce в `aead_nonce[0..12]` (`FrameID_LE (8 B) || CSPRNG_Salt (4 B)`), при этом `aead_nonce[12..24]` заполняются нулями. |
| **6** | `docs/plan/03_STATIC_BACKUP...` и `04_LIVE_COMPRESSION...` (Защита от самоархивации `Self-Inclusion Guard`) | Если пользователь укажет целевую папку для сохранения архива `.rsvx` **внутри** самой сжимаемой папки (например, источник `C:\Work`, а выходной архив `C:\Work\Backups\task.rsvx`), то сканер упакует архив сам в себя, а в Live-режиме запись каждого чекпоинта вызовет бесконечный цикл событий `FS Watcher`! | В оба движка (One-Shot и Live) добавлен обязательный фильтр **`Self-Inclusion Guard` / `Self-Exclusion Filter`**: канонический путь и `(dev, inode)` файлов `*.rsvx`, `*.rsvx.part`, `*.rsvx.wal` автоматически исключаются из обхода и из очереди событий `FsEventCollector`. |

---

## 2.1. Сводка исправлений четвертого прохода и фиксация сходимости на пятом проходе (Pass #4 & Pass #5 Convergence)

| # | Узел / Файл | Обнаруженная тонкость в Pass #4 | Внесенное исправление и результат Pass #5 |
| :- | :--- | :--- | :--- |
| **1** | `compression_research/00_INDEX.md` vs `04_COMPRESSION_CHAINS_AND_ML_ROUTER.md` | В оглавлении `00_INDEX.md` упоминалась энтропия `$H_0, H_1, H_2$`, тогда как в спецификации 24 признаков `04_COMPRESSION_CHAINS_AND_ML_ROUTER.md` используются `$H_0, H_1$` и информационный выигрыш `$\Delta H_{01} = H_0 - H_1$` (без построения 16 МБ триграммной таблицы $H_2$). | В `00_INDEX.md` исправлено на `$H_0, H_1$ и выигрыш $\Delta H_{01}$`. Проверено автотестом. |
| **2** | `docs/plan/02_CONTAINER_FORMAT...`, `03_STATIC_BACKUP...`, `06_STEP_BY_STEP...` (Единый формат `AAD` и режим без пароля) | В `03_STATIC_BACKUP` `AAD` описывался как `ArchiveUUID || FrameID`, а в `06_STEP_BY_STEP` как `ArchiveUUID || FrameID || UncompressedSize`. Кроме того, не было явно указано заполнение крипто-полей при создании задачи **без пароля** (`aead_cipher = 0`). | Во всех трех документах зафиксирован единый 34-байтный `AAD = ArchiveUUID (16 B) || FrameID_LE (8 B) || ChainRecipeID_LE (2 B) || UncompressedSize_LE (8 B)` и правило заполнения нулями (`0x00`) полей `kdf_salt / wrapped_master_key / aead_nonce / aead_auth_tag` при `aead_cipher = 0` с проверкой целостности по `BLAKE3`. |
| **3** | `docs/plan/03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md` (Защита от `Zip-Slip` при распаковке) | При извлечении файлов (включая вложенные архивы) в целевую папку требуется криптографическая и системная проверка на отсутствие `Path Traversal` (`../` или абсолютных путей). | В шаг 9 `RestoreFileFlow` добавлен обязательный фильтр **`Zip-Slip Guard`** (`resolved_path.starts_with(canonical_target_dir)` и запрет `..`). |
| **4** | `docs/plan/06_STEP_BY_STEP...` и `IMPLEMENTATION_PLAN.md` vs `04_LIVE_COMPRESSION...` | В `04_LIVE_COMPRESSION` аппаратный потолок CPU квоты был задан как `45%` (запас 5% до порога `< 50%`), а в `06_STEP_BY_STEP` и `IMPLEMENTATION_PLAN.md` оставались числа `48–49%` / `48%`. | Во всех файлах проекта потолок квоты CPU синхронизирован на уровне **`45%`**. |
| **5** | **Контрольный проход Pass #5 (Полная ревизия 14 файлов, 11 крейтов, 11 строк таблицы Silesia, 12 цепочек, 24 признаков, 26 стадий `TransformStage`, 3 бинарных заголовков)** | Проведена полная сквозная проверка всех 14 файлов, формул, смещений, списков крейтов (`reserv-format` .. `reserv-app`) и арифметики таблиц бенчмарков. | **Новых ошибок и расхождений не обнаружено (0 замечаний — достигнута точка сходимости).** |

---

## 3. Матрица трассируемости требований ТЗ (Requirements Traceability Matrix)

| ID | Требование заказчика | Где реализовано в документации | Статус |
| :- | :--- | :--- | :---: |
| **R-01** | Веб-панель либо `.exe` приложение с интерфейсом | `docs/plan/01_SYSTEM_ARCHITECTURE_AND_TECH_STACK.md`<br>`docs/plan/05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md` | **ПОДТВЕРЖДЕНО** |
| **R-02** | Управление задачами: создание, удаление, переименование, пауза, запуск | `docs/plan/05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md`<br>`docs/plan/06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md` | **ПОДТВЕРЖДЕНО** |
| **R-03** | Вариант задачи 1: сжать файл, папку или что угодно максимально эффективно (минимум места) | `docs/plan/03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md`<br>`compression_research/04_COMPRESSION_CHAINS_AND_ML_ROUTER.md` | **ПОДТВЕРЖДЕНО** |
| **R-04** | Возможность задать пароль архиву и указать папку, куда положить результат | `docs/plan/02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md`<br>`docs/plan/05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md` | **ПОДТВЕРЖДЕНО** |
| **R-05** | Изучить самые эффективные алгоритмы сжатия всех видов данных в отдельную папку проекта | Папка `compression_research/` (`00_INDEX.md` .. `04_COMPRESSION_CHAINS_AND_ML_ROUTER.md`) | **ПОДТВЕРЖДЕНО** |
| **R-06** | Строго без потерь (Bit-Exact Lossless) для всех типов данных, включая фото, видео и вложенные архивы | `compression_research/02_DATA_TYPE_SPECIFIC_COMPRESSION.md`<br>`compression_research/03_NESTED_ARCHIVES_AND_BIT_EXACT_RECONSTRUCTION.md` | **ПОДТВЕРЖДЕНО** |
| **R-07** | Скрипт или обученная ML-модель анализирует данные в папке и определяет цепочку сжатий или оптимальный алгоритм | `compression_research/04_COMPRESSION_CHAINS_AND_ML_ROUTER.md`<br>`docs/plan/06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md` | **ПОДТВЕРЖДЕНО** |
| **R-08** | Функционал распаковки архива (включая цепочки вложенных архивов) — вернуть файл к исходному состоянию в указанном месте | `docs/plan/03_STATIC_BACKUP_AND_DECOMPRESSION_ENGINE.md`<br>`docs/plan/05_UI_UX_AND_TASK_MANAGEMENT_SPEC.md` | **ПОДТВЕРЖДЕНО** |
| **R-09** | Вариант задачи 2: Live-сжатие постоянно изменяющихся данных (добавление, удаление, изменение) | `docs/plan/04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md` | **ПОДТВЕРЖДЕНО** |
| **R-10** | Сжимать в Live-режиме только когда загрузка процессора `< 50%` И нет активности пользователя `>= 15 минут` | `docs/plan/04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md` | **ПОДТВЕРЖДЕНО** |
| **R-11** | При наличии 20 папок (с подпапками) начинать сжатие с папок, где изменения были максимально давно, переходя к более актуальным, с учетом изменений в разных папках | `docs/plan/04_LIVE_COMPRESSION_ENGINE_AND_IDLE_SCHEDULER.md`<br>`scripts/verify_documentation.py` | **ПОДТВЕРЖДЕНО** |

---

## 4. Протокол прохождения финальной контрольной проверки (`scripts/verify_documentation.py`)

```text
=== ФИНАЛЬНАЯ КОНТРОЛЬНАЯ ПРОВЕРКА (CONTROL PASS #6) ДОКУМЕНТАЦИИ RESERV ===
[OK] 1. Проверено наличие всех 14 файлов (1625 строк, 163460 символов).
[OK] 2. Проверены все 32 перекрестных ссылок между файлами.
[OK] 3. Проверена матрица трассируемости требований (11/11 блоков ТЗ).
[OK] 4. Прямой парсинг hex-смещений и выравнивания из 02_CONTAINER_FORMAT_AND_CRYPTO_SPEC.md: {'SuperblockHeader': 128, 'SolidFrameHeader': 104, 'TailSuperblock': 64}
[OK] 5. Междокументная сверка цепочек, признаков и стадий TransformStage: {'chains_verified': 12, 'features_verified': 24, 'transform_stage_variants': 26}
[OK] 6. Проверка граничных условий CPU (<50% на 1..32 ядрах) и 49.7-дневного переполнения таймера: {'tested_core_topologies': [1, 2, 4, 8, 16, 32], 'wraparound_49_7_days_delta_ms': 960000}
[OK] 7. Проверка биективности формул YCgCo-R, Mid-Side, BCJ (+5), Salt [u8;20] и Self-Exclusion: {'ycgco_r_bijective_vectors': 1728, 'mid_side_bijective_pairs': 121, 'bcj_offset_consistent': True, 'salt_20b_and_self_exclusion_verified': True, 'canonical_34b_aad_and_zip_slip_verified': True, 'silesia_table_rows_verified': 11, 'workspace_crates_synced': 11}
[OK] 8. Контрольная проверка синтаксиса блоков кода, LaTeX-формул и REST/WS API: {'verified_code_blocks': 11, 'verified_display_math_blocks': 25, 'verified_api_endpoints': 12}
[OK] 9. Дискретно-событийная симуляция Live-планировщика (20 папок + 60 подпапок + мутации):
     - Сессия #1 (первые узлы): ['/folder_00/sub_a', '/folder_00/sub_b', '/folder_00/sub_c', '/folder_01/sub_a', '/folder_01/sub_b', '/folder_01/sub_c']
     - Сессия #2 (первая папка после мутаций): /folder_04
     - Сессия #2 (хвост очереди): ['/folder_01', '/folder_03']
     - Внутренний порядок подпапок в измененной /folder_03: ['/folder_03/sub_b', '/folder_03/sub_c', '/folder_03/sub_a']
=== КОНТРОЛЬНАЯ ПРОВЕРКА УСПЕШНО ЗАВЕРШЕНА: 0 ОШИБОК, 0 РАСХОЖДЕНИЙ ===
```
