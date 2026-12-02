"""
Комплексный сквозной набор тестов верификации RESERV (Этап 8 плана `06_STEP_BY_STEP_IMPLEMENTATION_ROADMAP.md`).
Проверяет:
1. Нативные C++20 биективные преобразования (CRC64-NVME, FastCDC, 24 признака, BCJ x86/ARM64/RISC-V, Shuffle, Delta, Mid-Side PCM16, YCgCo-R, BWT+MTF).
2. Точные размеры заголовков контейнера `.rsvx` (128 Б, 104 Б, 64 Б, 34 Б AAD) и шифрование Argon2id + XChaCha20-Poly1305 / AES-256-GCM.
3. Все 12 цепочек сжатия (CHAIN_01 .. CHAIN_12), обратимые префильтры и Zero-Inflation Guard.
4. Деконструкцию и 100% побитовую реконструкцию вложенных контейнеров (.zip, вложенный .zip в .zip, .tar.gz, .tar.xz, .pdf).
5. Полное и выборочное восстановление архивов `.rsvx` (включая извлечение файлов прямо изнутри вложенного .zip), Zip-Slip Guard и Self-Inclusion Guard.
6. Живое сжатие (Вариант 2): губернатор `CPU < 50% && Idle >= 15m` и планировщик `ColdFirstPriorityQueue` на иерархии из 20 папок с подпапками при динамических добавлениях, изменениях и удалениях файлов.
7. Все REST API эндпоинты веб-сервера управления задачами (`reserv_core.server:app`).
"""

from __future__ import annotations

import gzip
import io
import os
import subprocess
import sys
import tarfile
import time
import zlib
import zipfile
from pathlib import Path

import blake3
import pytest
from fastapi.testclient import TestClient

import reserv_core.analyzer as analyzer_module
from reserv_core.analyzer import IntelligentContentAnalyzer, SimilaritySolidClusterer
from reserv_core.codecs import (
    CANONICAL_CHAINS,
    execute_pipeline_forward,
    execute_pipeline_inverse,
)
from reserv_core.crypto import (
    create_key_hierarchy,
    decrypt_frame_payload,
    encrypt_frame_payload,
    unlock_key_hierarchy,
)
from reserv_core.engine import (
    OneShotBackupCoordinator,
    RestoreCoordinator,
    sanitize_relative_path,
)
from reserv_core.format_spec import (
    CIPHER_AES256_GCM,
    CIPHER_NONE,
    CIPHER_XCHACHA20_POLY1305,
    SOLID_FRAME_HEADER_SIZE,
    SUPERBLOCK_SIZE,
    TAIL_SUPERBLOCK_SIZE,
    SolidFrameHeader,
    SuperblockHeader,
    TailSuperblock,
)
from reserv_core.live_engine import (
    GOV_STATE_ACTIVE_COMPRESSING,
    GOV_STATE_PAUSED_HIGH_CPU,
    GOV_STATE_PAUSED_USER_ACTIVE,
    ColdFirstPriorityQueue,
    LiveCompressionSession,
    ResourceAndIdleGovernor,
)
from reserv_core.native_bridge import (
    arm64_bl_forward,
    arm64_bl_inverse,
    bcj_x86_forward,
    bcj_x86_inverse,
    bwt_mtf_forward,
    bwt_mtf_inverse,
    byte_shuffle_forward,
    byte_shuffle_inverse,
    crc64_nvme,
    delta_forward,
    delta_inverse,
    extract_features_24,
    fastcdc_chunk,
    mid_side_pcm16_forward,
    mid_side_pcm16_inverse,
    riscv_jal_forward,
    riscv_jal_inverse,
    ycgco_rgba_forward,
    ycgco_rgba_inverse,
)
from reserv_core.prefilters import (
    bcj2_four_stream_forward,
    bcj2_four_stream_inverse,
    columnar_split_forward,
    columnar_split_inverse,
    png_unfilter_ycgco_forward,
    png_unfilter_ycgco_inverse,
    riff_pcm_midside_forward,
    riff_pcm_midside_inverse,
    utf8_compact_forward,
    utf8_compact_inverse,
    wrt_forward,
    wrt_inverse,
    zero_run_forward,
    zero_run_inverse,
)
from reserv_core.reflate import deconstruct_container, reconstruct_container
from reserv_core import server as server_module
from reserv_core.server import app
from reserv_core.storage import TaskStorage, _make_valid_png, _make_valid_stereo_wav


def test_analyzer_lru_cache_uses_content_and_format_context(monkeypatch) -> None:
    analyzer = IntelligentContentAnalyzer(enable_micro_trial=False, cache_max_entries=1)
    original_extract = analyzer_module.extract_features_24
    calls = 0

    def counted_extract(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original_extract(*args, **kwargs)

    monkeypatch.setattr(analyzer_module, "extract_features_24", counted_extract)
    data = (b"repeatable source text with enough structure\n" * 256)
    first = analyzer.analyze_bytes(data, file_path="/old/first.txt")
    second = analyzer.analyze_bytes(data, file_path="/new/second.txt")

    assert calls == 1
    assert (first.path, first.rel_path) == ("/old/first.txt", "first.txt")
    assert (second.path, second.rel_path) == ("/new/second.txt", "second.txt")
    assert second.selected_chain == first.selected_chain
    assert analyzer.cache_hits == 1
    assert analyzer.cache_misses == 1

    # Расширение влияет на RuleGuard/маршрутизацию: нельзя переиспользовать результат
    # для другого формата даже при совпадающих байтах.
    analyzer.analyze_bytes(data, file_path="/new/third.csv")
    assert calls == 2
    assert analyzer.cache_misses == 2
    assert len(analyzer._analysis_cache) == 1  # лимит работает по LRU

    changed = data + b"modified"
    changed_result = analyzer.analyze_bytes(changed, file_path="/new/third.csv")
    assert calls == 3
    assert changed_result.size == len(changed)
    assert analyzer.cache_misses == 3


def test_app_and_cli_paths_are_independent_of_launch_directory(tmp_path, monkeypatch) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(tmp_path)

    assert Path(server_module.REPO_ROOT) == repo_root
    assert Path(server_module.UI_HTML_PATH).is_file()
    assert Path(server_module.DB_PATH).parent == repo_root / "workspace_data"
    page = TestClient(app).get("/")
    assert page.status_code == 200
    assert "RESERV" in page.text

    # A symlink invocation from another directory must still resolve the real checkout.
    cli_link = tmp_path / "reserv-cli"
    try:
        cli_link.symlink_to(repo_root / "bin" / "reserv")
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this platform")
    result = subprocess.run(
        [sys.executable, str(cli_link), "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "usage: reserv" in result.stdout

    # Runtime data can be redirected to writable storage independently of the checkout.
    configured_data_dir = tmp_path / "reserv-runtime-data"
    child_env = os.environ.copy()
    child_env["PYTHONPATH"] = str(repo_root)
    child_env["RESERV_DATA_DIR"] = str(configured_data_dir)
    child_env["SKIP_BOOTSTRAP"] = "1"
    path_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "from reserv_core.server import WORKSPACE_DATA_DIR, DB_PATH; "
            "print(WORKSPACE_DATA_DIR); print(DB_PATH)",
        ],
        cwd=tmp_path,
        env=child_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert path_probe.returncode == 0, path_probe.stderr
    assert path_probe.stdout.splitlines() == [
        str(configured_data_dir),
        str(configured_data_dir / "reserv_state.sqlite3"),
    ]


def test_native_cpp20_transforms_bijectivity() -> None:
    sample = os.urandom(4096) + b"\xE8\x10\x20\x00\x00\xE9\xF0\xFF\xFF\xFF" * 64

    assert bcj_x86_inverse(bcj_x86_forward(sample)) == sample
    assert arm64_bl_inverse(arm64_bl_forward(sample)) == sample
    assert riscv_jal_inverse(riscv_jal_forward(sample)) == sample

    for elem_bytes in (2, 4, 8):
        assert byte_shuffle_inverse(byte_shuffle_forward(sample, elem_bytes), elem_bytes) == sample

    for stride in (1, 2, 4, 8):
        assert delta_inverse(delta_forward(sample, stride), stride) == sample

    assert mid_side_pcm16_inverse(mid_side_pcm16_forward(sample)) == sample
    assert ycgco_rgba_inverse(ycgco_rgba_forward(sample)) == sample

    bwt_in = b"BANANA_ABRACADABRA_RESERV_LOSSLESS_COMPRESSION_TEST\n" * 40
    bwt_enc, p_idx = bwt_mtf_forward(bwt_in)
    assert bwt_mtf_inverse(bwt_enc, p_idx) == bwt_in

    feats, simhash = extract_features_24(bwt_in, len(bwt_in))
    assert len(feats) == 24
    assert 0.0 <= feats[5] <= 8.0
    assert 0.0 <= feats[6] <= feats[5] + 1e-6
    assert isinstance(simhash, int)

    cuts = fastcdc_chunk(sample * 40, min_size=4096, avg_size=16384, max_size=65536)
    assert cuts[-1] == len(sample) * 40
    assert crc64_nvme(b"123456789") != 0


def test_rsvx_binary_headers_and_aad_layout() -> None:
    sb = SuperblockHeader(archive_uuid=b"\xAA" * 16, catalog_offset=1024, catalog_size=512)
    packed_sb = sb.pack()
    assert len(packed_sb) == SUPERBLOCK_SIZE == 128
    unpacked_sb = SuperblockHeader.unpack(packed_sb)
    assert unpacked_sb.archive_uuid == b"\xAA" * 16
    assert unpacked_sb.catalog_offset == 1024

    fh = SolidFrameHeader(frame_id=7, chain_recipe_id=3, uncompressed_size=65536, compressed_size=12345)
    packed_fh = fh.pack()
    assert len(packed_fh) == SOLID_FRAME_HEADER_SIZE == 104
    aad = fh.build_aad(sb.archive_uuid)
    assert len(aad) == 34

    tsb = TailSuperblock(generation_id=2, total_frames=5, total_uncompressed_bytes=100000, total_compressed_bytes=25000)
    packed_tsb = tsb.pack()
    assert len(packed_tsb) == TAIL_SUPERBLOCK_SIZE == 64
    unpacked_tsb = TailSuperblock.unpack(packed_tsb)
    assert unpacked_tsb.generation_id == 2
    assert unpacked_tsb.total_frames == 5


def test_crypto_key_hierarchy_and_aead_modes() -> None:
    aad = b"A" * 34
    payload = b"Top secret compressed frame payload" * 50

    for cipher_id in (CIPHER_XCHACHA20_POLY1305, CIPHER_AES256_GCM):
        kh = create_key_hierarchy("StrongPass!2026", cipher_id=cipher_id, fast_kdf=True)
        assert len(kh.kdf_salt) == 20
        assert len(kh.wrapped_master_key) == 48

        unlocked = unlock_key_hierarchy(
            cipher_id=cipher_id,
            kdf_id=kh.kdf_id,
            kdf_salt=kh.kdf_salt,
            argon2_mem_mib=kh.argon2_mem_mib,
            argon2_iters=kh.argon2_iters,
            argon2_lanes=kh.argon2_lanes,
            wrapped_master_key=kh.wrapped_master_key,
            password="StrongPass!2026",
        )
        assert unlocked.k_data == kh.k_data
        assert unlocked.k_meta == kh.k_meta

        ct, nonce, tag = encrypt_frame_payload(cipher_id, kh.k_data, 1, payload, aad)
        pt = decrypt_frame_payload(cipher_id, unlocked.k_data, nonce, ct, tag, aad)
        assert pt == payload

        with pytest.raises(ValueError):
            unlock_key_hierarchy(
                cipher_id=cipher_id,
                kdf_id=kh.kdf_id,
                kdf_salt=kh.kdf_salt,
                argon2_mem_mib=kh.argon2_mem_mib,
                argon2_iters=kh.argon2_iters,
                argon2_lanes=kh.argon2_lanes,
                wrapped_master_key=kh.wrapped_master_key,
                password="WrongPassword",
            )


def test_prefilters_and_all_12_chains_roundtrip() -> None:
    ru_en_text = (
        "Привет мир! Это проверка обратимого префильтра UTF-8 и словарного кодирования WRT.\n"
        "The quick brown fox jumps over the lazy dog 1234567890.\n"
    ).encode("utf-8") * 80
    u_enc, u_aux = utf8_compact_forward(ru_en_text)
    assert utf8_compact_inverse(u_enc, u_aux) == ru_en_text

    w_enc, w_aux = wrt_forward(ru_en_text)
    assert wrt_inverse(w_enc, w_aux) == ru_en_text

    csv_data = ("id,name,score,city\n" + "\n".join(f"{i},user_{i},{i*10},Helsinki" for i in range(200))).encode("utf-8")
    c_enc, c_aux = columnar_split_forward(csv_data)
    assert columnar_split_inverse(c_enc, c_aux) == csv_data

    ndjson_data = ("\n".join(f'{{"id":{i},"status":"ACTIVE","val":{i*3}}}' for i in range(150)) + "\n").encode("utf-8")
    n_enc, n_aux = columnar_split_forward(ndjson_data)
    assert columnar_split_inverse(n_enc, n_aux) == ndjson_data

    exe_data = b"MZ\x90\x00" + (b"\x55\x48\x89\xE5\xE8\x10\x00\x00\x00\x0F\x85\x20\x00\x00\x00" * 300)
    b_enc, b_aux = bcj2_four_stream_forward(exe_data)
    assert bcj2_four_stream_inverse(b_enc, b_aux) == exe_data

    z_data = b"\x00" * 500 + b"DATA" + b"\x00" * 1000
    z_enc, z_aux = zero_run_forward(z_data)
    assert zero_run_inverse(z_enc, z_aux) == z_data

    png_bytes = _make_valid_png(32, 32)
    p_enc, p_aux = png_unfilter_ycgco_forward(png_bytes)
    assert png_unfilter_ycgco_inverse(p_enc, p_aux) == png_bytes

    wav_bytes = _make_valid_stereo_wav(1024)
    a_enc, a_aux = riff_pcm_midside_forward(wav_bytes)
    assert riff_pcm_midside_inverse(a_enc, a_aux) == wav_bytes

    # Прогон всех 12 цепочек сжатия (CHAIN_01 .. CHAIN_12)
    for chain_id in CANONICAL_CHAINS:
        comp, stages = execute_pipeline_forward(chain_id, ru_en_text)
        restored = execute_pipeline_inverse(comp, stages)
        assert restored == ru_en_text

    # Проверка Zero-Inflation Guard на криптографически случайном потоке
    random_blob = os.urandom(32768)
    comp_rand, stages_rand = execute_pipeline_forward("CHAIN_01", random_blob)
    assert len(comp_rand) == len(random_blob)
    assert execute_pipeline_inverse(comp_rand, stages_rand) == random_blob


def test_recursive_nested_reflate_bit_exact() -> None:
    # Создаем вложенный ZIP внутри внешнего ZIP + TAR.GZ + PDF с FlateDecode
    inner_zip_io = io.BytesIO()
    with zipfile.ZipFile(inner_zip_io, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as izf:
        izf.writestr("deep/secret_code.py", "def compute():\n    return 42\n" * 100)
    inner_zip_bytes = inner_zip_io.getvalue()

    outer_zip_io = io.BytesIO()
    with zipfile.ZipFile(outer_zip_io, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as ozf:
        ozf.writestr("readme.txt", "Outer archive documentation text.\n" * 80)
        ozf.writestr("nested/inner_bundle.zip", inner_zip_bytes)
    outer_zip_bytes = outer_zip_io.getvalue()

    dec_zip = deconstruct_container(outer_zip_bytes, "outer.zip")
    assert dec_zip.is_deconstructed
    assert any("nested/inner_bundle.zip!/deep/secret_code.py" in vf.inner_path for vf in dec_zip.virtual_files)
    rebuilt_zip = reconstruct_container(dec_zip.unified_uncompressed_stream, dec_zip.recipe_bytes)
    assert blake3.blake3(rebuilt_zip).digest() == blake3.blake3(outer_zip_bytes).digest()
    assert rebuilt_zip == outer_zip_bytes

    # Проверка PDF с потоком /FlateDecode
    flate_body = zlib.compress(b"BT /F1 24 Tf 100 700 Td (Hello RESERV Lossless PDF) Tj ET\n" * 50, level=6)
    pdf_bytes = (
        b"%PDF-1.7\n1 0 obj\n<< /Length "
        + str(len(flate_body)).encode("ascii")
        + b" /Filter /FlateDecode >>\nstream\n"
        + flate_body
        + b"\nendstream\nendobj\n%%EOF\n"
    )
    dec_pdf = deconstruct_container(pdf_bytes, "sample.pdf")
    assert dec_pdf.is_deconstructed
    rebuilt_pdf = reconstruct_container(dec_pdf.unified_uncompressed_stream, dec_pdf.recipe_bytes)
    assert rebuilt_pdf == pdf_bytes


def test_oneshot_backup_and_full_and_selective_restore(tmp_path) -> None:
    src_dir = tmp_path / "source_project"
    (src_dir / "code").mkdir(parents=True)
    (src_dir / "nested").mkdir(parents=True)

    f1 = src_dir / "code" / "main.py"
    f1.write_text("import sys\nprint('RESERV test')\n" * 120, encoding="utf-8")

    # Вложенный ZIP-архив
    zpath = src_dir / "nested" / "package.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("inner_folder/config.json", '{"enabled": true, "threads": 8}\n' * 40)

    archive_file = tmp_path / "backups" / "project_encrypted.rsvx"
    coord = OneShotBackupCoordinator(solid_frame_size_mb=8, enable_reflate=True, enable_dedup=True)
    bstats = coord.create_backup(
        source_paths=[str(src_dir)],
        output_archive_path=str(archive_file),
        password="VaultPassword#2026",
        aead_cipher=CIPHER_XCHACHA20_POLY1305,
        fast_kdf=True,
    )
    assert bstats.total_files == 2
    assert bstats.nested_containers_deconstructed == 1
    assert bstats.encrypted is True
    assert os.path.isfile(archive_file)

    # 1. Полная распаковка и проверка побитовой идентичности (включая реконструированный ZIP)
    full_dest = tmp_path / "restored_full"
    rc = RestoreCoordinator()
    rstats = rc.restore(
        archive_path=str(archive_file),
        destination_path=str(full_dest),
        password="VaultPassword#2026",
    )
    assert rstats.restored_files == 2
    assert rstats.reconstructed_nested_containers == 1
    assert (full_dest / "code" / "main.py").read_bytes() == f1.read_bytes()
    assert (full_dest / "nested" / "package.zip").read_bytes() == zpath.read_bytes()

    # 2. Выборочная распаковка файла ПРЯМО ИЗНУТРИ вложенного ZIP-архива
    #    (и одновременная распаковка внешнего .zip и внутреннего файла в одну папку без конфликта имен!)
    selective_dest = tmp_path / "restored_selective"
    rstats_sel = rc.restore(
        archive_path=str(archive_file),
        destination_path=str(selective_dest),
        password="VaultPassword#2026",
        selected_paths=[
            "nested/package.zip",
            "nested/package.zip!/inner_folder/config.json",
        ],
        include_virtual_inner=True,
    )
    assert rstats_sel.restored_files == 2
    assert (selective_dest / "nested" / "package.zip").read_bytes() == zpath.read_bytes()
    extracted_inner = selective_dest / "nested" / "package.zip_contents" / "inner_folder" / "config.json"
    assert extracted_inner.is_file()
    assert extracted_inner.read_text(encoding="utf-8") == '{"enabled": true, "threads": 8}\n' * 40

    # 3. Проверка Zip-Slip Guard
    with pytest.raises(ValueError, match="Zip-Slip Guard"):
        sanitize_relative_path("../../etc/passwd", str(full_dest))


def test_live_compression_20_folders_cold_first_and_governor(tmp_path) -> None:
    live_root = tmp_path / "live_20_dirs"
    now = time.time()

    # Создаем 20 папок с подпапками и градиентом возраста от 200 дней назад (folder_01) до 10 дней назад (folder_20)
    for i in range(1, 21):
        age_days = (21 - i) * 10
        mtime = now - age_days * 86400
        dpath = live_root / f"folder_{i:02d}" / "sub_a"
        dpath.mkdir(parents=True)
        fpath = dpath / f"data_{i:02d}.txt"
        fpath.write_text(f"Folder {i:02d} content\n" * 30, encoding="utf-8")
        os.utime(fpath, (mtime, mtime))
        os.utime(dpath, (mtime, mtime))

    gov = ResourceAndIdleGovernor()
    out_rsvx = tmp_path / "live_out.rsvx"
    sess = LiveCompressionSession(
        task_id="live-test-20",
        source_paths=[str(live_root)],
        output_archive_path=str(out_rsvx),
        governor=gov,
    )

    # Проверяем, что самая холодная папка — folder_01/sub_a (200 дней назад)
    coldest_1 = sess.queue.peek_coldest()
    assert coldest_1 is not None
    assert coldest_1.rel_path == "folder_01/sub_a"

    # 1. Проверяем блокировку при активности пользователя (Idle = 0 с < 900 с)
    gov.notify_user_activity()
    step_blocked_idle = sess.step_compress_coldest_folder(force_bypass_governor=False)
    assert step_blocked_idle["executed"] is False
    assert step_blocked_idle["governor"]["state"] == GOV_STATE_PAUSED_USER_ACTIVE

    # 2. Проверяем блокировку при высокой загрузке ЦП (CPU = 65% >= 50%)
    gov.set_simulation_metrics(cpu_pct=65.0, idle_sec=1200.0)
    step_blocked_cpu = sess.step_compress_coldest_folder(force_bypass_governor=False)
    assert step_blocked_cpu["executed"] is False
    assert step_blocked_cpu["governor"]["state"] == GOV_STATE_PAUSED_HIGH_CPU

    # 3. Разрешаем работу (CPU = 20% < 50%, Idle = 1000 с >= 900 с)
    gov.set_simulation_metrics(cpu_pct=20.0, idle_sec=1000.0)
    step_ok_1 = sess.step_compress_coldest_folder(force_bypass_governor=False)
    assert step_ok_1["executed"] is True
    assert step_ok_1["compressed_dir"] == "folder_01/sub_a"

    # Теперь следующая самая холодная папка — folder_02/sub_a (190 дней назад)
    coldest_2 = sess.queue.peek_coldest()
    assert coldest_2 is not None
    assert coldest_2.rel_path == "folder_02/sub_a"

    # 4. Модифицируем файл в folder_02/sub_a прямо сейчас -> она становится самой теплой и уходит в хвост очереди!
    f2_path = live_root / "folder_02" / "sub_a" / "data_02.txt"
    f2_path.write_text("Updated right now!\n" * 40, encoding="utf-8")
    now_ns = int(time.time() * 1e9)
    os.utime(f2_path, ns=(now_ns, now_ns))
    sess.queue.on_filesystem_event(
        event_type="modified",
        abs_file_path=str(f2_path),
        rel_dir="folder_02/sub_a",
        rel_file_path="folder_02/sub_a/data_02.txt",
        mtime_ns=now_ns,
    )

    # Проверяем, что голова очереди мгновенно переключилась на folder_03/sub_a (180 дней назад),
    # а folder_02/sub_a переместилась в самый конец (rank #19 из 19 оставшихся)!
    coldest_after_shift = sess.queue.peek_coldest()
    assert coldest_after_shift is not None
    assert coldest_after_shift.rel_path == "folder_03/sub_a"

    q_snap = sess.queue.get_ordered_queue_snapshot()
    dirty_only = [d for d in q_snap if d["dirty_count"] > 0]
    assert dirty_only[0]["rel_path"] == "folder_03/sub_a"
    assert dirty_only[-1]["rel_path"] == "folder_02/sub_a"


def test_fastapi_server_endpoints(tmp_path, monkeypatch) -> None:
    test_ws = tmp_path / "workspace_data"
    test_db = test_ws / "reserv_state.sqlite3"
    monkeypatch.setattr(server_module, "WORKSPACE_DATA_DIR", str(test_ws))
    monkeypatch.setattr(server_module, "DB_PATH", str(test_db))
    test_storage = TaskStorage(str(test_db))
    monkeypatch.setattr(server_module, "storage", test_storage)
    monkeypatch.delenv("SKIP_BOOTSTRAP", raising=False)
    server_module._bootstrap_initial_demo_runs()
    client = TestClient(app)

    r_ov = client.get("/api/v1/system/overview")
    assert r_ov.status_code == 200
    assert r_ov.json()["status"] == "ok"

    r_tasks = client.get("/api/v1/tasks")
    assert r_tasks.status_code == 200
    tasks = r_tasks.json()["tasks"]
    assert len(tasks) >= 2

    live_task = next(t for t in tasks if t["task_mode"] == "LIVE_CONTINUOUS")
    r_cq = client.get(f"/api/v1/tasks/{live_task['id']}/cold-queue")
    assert r_cq.status_code == 200
    assert r_cq.json()["total_directories"] >= 20

    one_shot = next(t for t in tasks if t["task_mode"] == "ONE_SHOT_MAX")
    r_insp = client.post(
        "/api/v1/archives/inspect",
        json={"archive_path": one_shot["output_archive_path"]},
    )
    assert r_insp.status_code == 200
    assert len(r_insp.json()["files"]) >= 8

    restore_target = tmp_path / "api_restored"
    r_rest = client.post(
        "/api/v1/archives/restore",
        json={
            "archive_path": one_shot["output_archive_path"],
            "destination_path": str(restore_target),
        },
    )
    assert r_rest.status_code == 200
    assert r_rest.json()["restore_stats"]["restored_files"] >= 8


def test_progress_snapshot_filters_metadata_and_clamps_fraction(monkeypatch) -> None:
    monkeypatch.setattr(server_module, "task_progress", {})
    server_module._publish_task_progress(
        "task-progress-test",
        "analyzing",
        1.7,
        {"analyzed_files": 3, "total_files": 8, "source_path": "/private/source"},
    )
    snapshot = server_module._snapshot_task_progress()["task-progress-test"]
    assert snapshot["progress"] == 1.0
    assert snapshot["status"] == "RUNNING"
    assert snapshot["details"] == {"analyzed_files": 3, "total_files": 8}


def test_oneshot_progress_is_published_over_websocket(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(server_module, "storage", TaskStorage(str(tmp_path / "progress.sqlite3")))
    monkeypatch.setattr(server_module, "live_sessions", {})
    monkeypatch.setattr(server_module, "task_progress", {})

    source = tmp_path / "progress-source"
    source.mkdir()
    (source / "notes.txt").write_text("progress telemetry test\n" * 50, encoding="utf-8")
    client = TestClient(app)
    created = client.post(
        "/api/v1/tasks",
        json={
            "name": "One-Shot progress integration test",
            "task_mode": "ONE_SHOT_MAX",
            "source_paths": [str(source)],
            "output_archive_path": str(tmp_path / "progress.rsvx"),
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["id"]
    duplicate_path = client.post(
        "/api/v1/tasks",
        json={
            "name": "Duplicate output path should be rejected",
            "task_mode": "ONE_SHOT_MAX",
            "source_paths": [str(source)],
            "output_archive_path": str(tmp_path / "progress.rsvx"),
        },
    )
    assert duplicate_path.status_code == 409

    # Повторный запуск и destructive/control-запросы не должны пересекаться с активной записью.
    assert server_module._reserve_task_run(task_id)
    assert client.post(f"/api/v1/tasks/{task_id}/start").status_code == 409
    assert client.post(f"/api/v1/tasks/{task_id}/pause").status_code == 409
    assert client.delete(f"/api/v1/tasks/{task_id}").status_code == 409
    server_module._release_task_run(task_id)

    started = client.post(f"/api/v1/tasks/{task_id}/start")
    assert started.status_code == 200
    progress = server_module._snapshot_task_progress()[task_id]
    assert progress["status"] == "COMPLETED"
    assert progress["phase"] == "completed"
    assert progress["progress"] == 1.0

    with client.websocket_connect("/api/v1/ws/events") as websocket:
        tick = websocket.receive_json()
        assert tick["type"] == "telemetry_tick"
        assert tick["task_progress"][task_id]["status"] == "COMPLETED"
        assert tick["task_progress"][task_id]["progress"] == 1.0

    deleted = client.delete(f"/api/v1/tasks/{task_id}")
    assert deleted.status_code == 200
    assert task_id not in server_module._snapshot_task_progress()


def test_live_task_pause_and_resume_rest_api(tmp_path, monkeypatch) -> None:
    # Изолируем персистентное хранилище и in-memory сессии от демонстрационных задач.
    monkeypatch.setattr(server_module, "storage", TaskStorage(str(tmp_path / "tasks.sqlite3")))
    monkeypatch.setattr(server_module, "live_sessions", {})

    source = tmp_path / "empty-live-source"
    source.mkdir()
    client = TestClient(app)
    created = client.post(
        "/api/v1/tasks",
        json={
            "name": "Pause/resume API test",
            "task_mode": "LIVE_CONTINUOUS",
            "source_paths": [str(source)],
            "output_archive_path": str(tmp_path / "live-test.rsvx"),
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["id"]

    try:
        started = client.post(f"/api/v1/tasks/{task_id}/start")
        assert started.status_code == 200
        session = server_module.live_sessions[task_id]
        assert session._thread is not None and session._thread.is_alive()

        paused = client.post(f"/api/v1/tasks/{task_id}/pause")
        assert paused.status_code == 200
        assert paused.json()["task"]["status"] == "PAUSED"
        assert session._thread is not None and not session._thread.is_alive()
        assert server_module._snapshot_task_progress()[task_id]["status"] == "PAUSED"

        resumed = client.post(f"/api/v1/tasks/{task_id}/resume")
        assert resumed.status_code == 200
        assert resumed.json()["task"]["status"] == "ACTIVE_MONITORING"
        assert session._thread is not None and session._thread.is_alive()
        assert server_module._snapshot_task_progress()[task_id]["status"] == "WAITING"
    finally:
        client.delete(f"/api/v1/tasks/{task_id}")


def test_code_review_adversarial_edge_cases(tmp_path) -> None:
    # 1. BCJ x86 на пограничных 24-битных переходах (0x00FFFFFC + i + 5 -> пересечение 0x01000000)
    edge_x86 = (
        b"\x90" * 32
        + b"\xE8\xFC\xFF\xFF\x00"
        + b"\xE9\x02\x00\x00\xFF"
        + b"\xE8\xFF\xFF\xFF\x00"
        + b"\xE8\x11\x22"  # Завершающий неполный 0xE8 в последних 3 байтах
    )
    assert bcj_x86_inverse(bcj_x86_forward(edge_x86)) == edge_x86

    # 2. BCJ2 4-Stream с завершающим байтом 0xE8 в последних 4 байтах потока
    edge_bcj2 = b"MZ" + (b"\xE8\x10\x00\x00\x00" * 20) + b"\xE8\xAA\xBB"
    b2_main, b2_aux = bcj2_four_stream_forward(edge_bcj2)
    assert bcj2_four_stream_inverse(b2_main, b2_aux) == edge_bcj2

    # 3. JPEG Lossless Transcoder (CHAIN_06) с одиночным 0xFF на самом конце файла и маркерами 0xFF 0x00 / 0xFF 0xD0
    synthetic_jpeg = (
        b"\xFF\xD8"
        + b"\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        + b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00"
        + (b"\x12\x34\xFF\x00\x56\x78\xFF\xD0\x9A\xBC" * 80)
        + b"\xFF\xD9\xFF"
    )
    j_comp, j_stages = execute_pipeline_forward("CHAIN_06", synthetic_jpeg)
    assert execute_pipeline_inverse(j_comp, j_stages) == synthetic_jpeg

    # 4. SuperblockHeader сохраняет created_utc_ns, а TailSuperblock сохраняет 64-битный total_compressed_bytes > 4 ГБ
    now_ns = 1760700000123000000
    sb = SuperblockHeader(created_utc_ns=now_ns, catalog_offset=9876543210, catalog_size=123456)
    sb_unpacked = SuperblockHeader.unpack(sb.pack())
    assert sb_unpacked.created_utc_ns == now_ns
    assert sb_unpacked.catalog_offset == 9876543210
    assert sb_unpacked.catalog_size == 123456

    huge_comp = (1 << 35) + 777  # > 34 ГБ
    tsb = TailSuperblock(
        generation_id=12,
        total_frames=500000,
        total_uncompressed_bytes=huge_comp * 2,
        total_compressed_bytes=huge_comp,
    )
    tsb_unpacked = TailSuperblock.unpack(tsb.pack())
    assert tsb_unpacked.total_compressed_bytes == huge_comp
    assert tsb_unpacked.total_frames == 500000

    # 5. Распространение subtree_max_mtime_ns снизу вверх и синхронизация удалений (Tombstone) при 0 грязных файлов
    root_d = tmp_path / "tree_test"
    sub_d = root_d / "parent_dir" / "child_dir"
    sub_d.mkdir(parents=True)
    f_child = sub_d / "doc.txt"
    f_child.write_text("Subtree mtime propagation test\n" * 20, encoding="utf-8")
    target_mtime = 1700000000
    os.utime(f_child, (target_mtime, target_mtime))

    sess = LiveCompressionSession(
        task_id="rev-tree",
        source_paths=[str(root_d)],
        output_archive_path=str(tmp_path / "tree.rsvx"),
    )
    parent_node = sess.queue.nodes_by_rel["parent_dir"]
    child_node = sess.queue.nodes_by_rel["parent_dir/child_dir"]
    assert parent_node.subtree_max_mtime_ns >= child_node.own_max_mtime_ns > 0

    # Сжимаем единственную грязную папку
    res1 = sess.step_compress_coldest_folder(force_bypass_governor=True)
    assert res1["executed"] is True
    assert sess.queue.peek_coldest() is None

    # Удаляем уже сжатый файл при 0 грязных файлов и проверяем, что следующий шаг синхронизирует удаление в архиве
    f_child.unlink()
    sess.queue.on_filesystem_event(
        event_type="deleted",
        abs_file_path=str(f_child),
        rel_dir="parent_dir/child_dir",
        rel_file_path="parent_dir/child_dir/doc.txt",
    )
    assert sess.queue.pending_tombstone_sync is True
    res2 = sess.step_compress_coldest_folder(force_bypass_governor=True)
    assert res2["executed"] is True
    assert res2["backup_stats"]["total_files"] == 0


def test_code_review_pass_2_gzip_flags_csv_leading_blank_and_multi_source_collision(tmp_path) -> None:
    # 1. GZIP с флагом FNAME (0x08, встроенное имя файла в заголовке GZIP)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="embedded_original_name.tar", mode="wb", fileobj=gz_buf, compresslevel=6, mtime=1700000000) as gzf:
        gzf.write(b"GZIP with RFC 1952 FNAME header flag test payload\n" * 120)
    gz_bytes = gz_buf.getvalue()
    assert (gz_bytes[3] & 0x08) != 0  # Проверяем, что флаг FNAME действительно установлен

    dec_gz = deconstruct_container(gz_bytes, "archive_with_fname.gz")
    assert dec_gz.is_deconstructed is True
    rebuilt_gz = reconstruct_container(dec_gz.unified_uncompressed_stream, dec_gz.recipe_bytes)
    assert rebuilt_gz == gz_bytes

    # 2. ColumnarSplit на CSV с пустой первой строкой (\n в начале файла)
    csv_leading_blank = (
        b"\n"
        + b"col1,col2,col3\n"
        + b"".join(f"val_{i},item_{i},{i * 5}\n".encode("utf-8") for i in range(60))
    )
    cs_enc, cs_aux = columnar_split_forward(csv_leading_blank)
    assert cs_aux != b""
    assert columnar_split_inverse(cs_enc, cs_aux) == csv_leading_blank

    # 3. Резервное копирование двух отдельных файлов с одинаковым именем из разных папок без перезаписи
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    fa = dir_a / "settings.conf"
    fb = dir_b / "settings.conf"
    fa.write_text("config_from_dir_a = 100\n" * 30, encoding="utf-8")
    fb.write_text("config_from_dir_b = 200\n" * 30, encoding="utf-8")

    out_arch = tmp_path / "multi_src.rsvx"
    coord = OneShotBackupCoordinator()
    bstats = coord.create_backup(
        source_paths=[str(fa), str(fb)],
        output_archive_path=str(out_arch),
        fast_kdf=True,
    )
    assert bstats.total_files == 2

    rest_dir = tmp_path / "restored_multi"
    rc = RestoreCoordinator()
    rstats = rc.restore(archive_path=str(out_arch), destination_path=str(rest_dir))
    assert rstats.restored_files == 2
    assert (rest_dir / "settings.conf").read_text(encoding="utf-8") == fa.read_text(encoding="utf-8")
    assert (rest_dir / "dir_b" / "settings.conf").read_text(encoding="utf-8") == fb.read_text(encoding="utf-8")


def test_code_review_pass_3_empty_inner_zip_zstd_dict_and_readonly_dir_reextract(tmp_path) -> None:
    from reserv_core.codecs import execute_stage_forward, execute_stage_inverse, train_zstd_dictionary
    from reserv_core.format_spec import TransformStageName

    # 1. Обучение словаря Zstd (FastCOVER) и самодостаточная распаковка без повторной передачи словаря
    samples = [
        f'{{"user_id": {i}, "org": "reserv-enterprise", "role": "auditor", "region": "eu-north"}}\n'.encode("utf-8") * 4
        for i in range(40)
    ]
    zdict_bytes = train_zstd_dictionary(samples, dict_size=4096)
    assert zdict_bytes is not None
    stage_spec = {"stage": TransformStageName.ZSTD, "level": 19}
    comp_d, aux_d = execute_stage_forward(stage_spec, b"".join(samples), zstd_dict_bytes=zdict_bytes)
    assert execute_stage_inverse(stage_spec, comp_d, aux_d, zstd_dict_bytes=None) == b"".join(samples)

    # 2. Вложенный ZIP с пустым (0 байт) внутренним файлом + две исходные папки с одинаковым именем `shared`
    proj_1 = tmp_path / "proj_1" / "shared"
    proj_2 = tmp_path / "proj_2" / "shared"
    proj_1.mkdir(parents=True)
    proj_2.mkdir(parents=True)

    ro_sub = proj_1 / "readonly_sub"
    ro_sub.mkdir()
    (ro_sub / "locked.txt").write_text("Read-only directory file payload\n" * 20, encoding="utf-8")
    os.chmod(ro_sub, 0o555)

    z_empty = proj_2 / "with_empty.zip"
    with zipfile.ZipFile(z_empty, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("zero_bytes.txt", b"")
        zf.writestr("non_empty.txt", "Non-empty inner payload\n" * 30)

    try:
        arch_p = tmp_path / "pass3.rsvx"
        coord = OneShotBackupCoordinator()
        bstats = coord.create_backup(
            source_paths=[str(proj_1), str(proj_2)],
            output_archive_path=str(arch_p),
            fast_kdf=True,
        )
        assert bstats.total_files == 2

        dest_p = tmp_path / "pass3_restored"
        rc = RestoreCoordinator()
        # Первая распаковка (устанавливает права 0o555 на readonly_sub)
        r1 = rc.restore(archive_path=str(arch_p), destination_path=str(dest_p), include_virtual_inner=True)
        assert r1.restored_files == 4
        # Повторная распаковка поверх уже существующей 0o555 директории (не должна падать с PermissionError!)
        r2 = rc.restore(archive_path=str(arch_p), destination_path=str(dest_p), include_virtual_inner=True)
        assert r2.restored_files == 4
        restored_ro_dir = dest_p / "shared" / "readonly_sub"
        assert (restored_ro_dir.stat().st_mode & 0o777) == 0o555
    finally:
        os.chmod(ro_sub, 0o755)
        if ( tmp_path / "pass3_restored" / "shared" / "readonly_sub").exists():
            os.chmod(tmp_path / "pass3_restored" / "shared" / "readonly_sub", 0o755)


def test_code_review_pass_4_mono_wav_nested_stored_zip_3byte_utf8_and_deleted_dir_cleanup(tmp_path) -> None:
    import math
    import shutil
    import struct
    from reserv_core.native_bridge import extract_features_24
    from reserv_core.prefilters import riff_pcm_midside_forward, riff_pcm_midside_inverse

    # 1. Mono 16-bit WAV (mode=2) и 8-bit WAV (fallback passthrough) в riff_pcm_midside
    mono_pcm = b"".join(struct.pack("<h", int(4000 * math.sin(i / 16.0))) for i in range(1024))
    mono_wav = (
        struct.pack(
            "<4sI4s4sIHHIIHH4sI",
            b"RIFF",
            36 + len(mono_pcm),
            b"WAVE",
            b"fmt ",
            16,
            1,  # PCM
            1,  # Mono (1 channel)
            22050,
            22050 * 2,
            2,
            16,
            b"data",
            len(mono_pcm),
        )
        + mono_pcm
    )
    t_mono, aux_mono = riff_pcm_midside_forward(mono_wav)
    assert aux_mono != b""
    assert riff_pcm_midside_inverse(t_mono, aux_mono) == mono_wav

    wav_8bit = (
        struct.pack(
            "<4sI4s4sIHHIIHH4sI",
            b"RIFF",
            36 + 512,
            b"WAVE",
            b"fmt ",
            16,
            1,
            1,
            8000,
            8000,
            1,
            8,  # 8-bit PCM (не должен искажаться 16-битным шаффлом)
            b"data",
            512,
        )
        + bytes(i & 0xFF for i in range(512))
    )
    t_8b, aux_8b = riff_pcm_midside_forward(wav_8bit)
    assert aux_8b == b"" and t_8b == wav_8bit

    # 2. Вложенный ZIP, упакованный методом ZIP_STORED (method=0) внутри внешнего ZIP
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as izf:
        izf.writestr("deep_doc.txt", "Nested inside ZIP_STORED outer archive!\n" * 60)
    inner_bytes = inner_buf.getvalue()

    outer_buf = io.BytesIO()
    with zipfile.ZipFile(outer_buf, "w", compression=zipfile.ZIP_STORED) as ozf:
        ozf.writestr("inner_stored.zip", inner_bytes)
    outer_bytes = outer_buf.getvalue()

    dec_stored = deconstruct_container(outer_bytes, "outer_stored.zip")
    assert dec_stored.is_deconstructed is True
    v_paths = [vf.inner_path for vf in dec_stored.virtual_files]
    assert "inner_stored.zip" in v_paths
    assert "inner_stored.zip!/deep_doc.txt" in v_paths
    assert reconstruct_container(dec_stored.unified_uncompressed_stream, dec_stored.recipe_bytes) == outer_bytes

    # 3. 3-байтовый/4-байтовый UTF-8 (f11) и CSV без завершающего \n (f19 == 1.0)
    utf8_3b_sample = ("«Типографские кавычки — и символы CJK 中文 🚀»\n" * 40).encode("utf-8")
    feats_u, _ = extract_features_24(utf8_3b_sample, len(utf8_3b_sample))
    assert feats_u[10] > 0.40  # f11_utf8_multibyte_density учитывает 2-, 3- и 4-байтовые последовательности

    csv_no_trailing_nl = b"id,name,score,region\n1,alice,95,eu\n2,bob,88,us"
    feats_csv, _ = extract_features_24(csv_no_trailing_nl, len(csv_no_trailing_nl))
    assert abs(feats_csv[18] - 1.0) < 1e-6  # f19_delimiter_regularity_score == 1.0 даже без финального \n

    # 4. Очистка удаленных поддиректорий при повторном scan_roots в ColdFirstPriorityQueue
    live_root = tmp_path / "live_prune_test"
    sub_keep = live_root / "keep_dir"
    sub_gone = live_root / "ephemeral_dir"
    sub_keep.mkdir(parents=True)
    sub_gone.mkdir(parents=True)
    (sub_keep / "a.txt").write_text("keep", encoding="utf-8")
    (sub_gone / "b.txt").write_text("gone", encoding="utf-8")

    q = ColdFirstPriorityQueue()
    q.scan_roots([str(live_root)])
    assert "ephemeral_dir" in q.nodes_by_rel
    shutil.rmtree(sub_gone)
    q.scan_roots([str(live_root)])
    assert "ephemeral_dir" not in q.nodes_by_rel


def test_code_review_pass_5_cancel_part_cleanup_jpeg_fill_bytes_frame_tamper_and_traversal(tmp_path) -> None:
    from reserv_core.codecs import _jpeg_lossless_forward, _jpeg_lossless_inverse
    from reserv_core.format_spec import SOLID_FRAME_HEADER_SIZE

    # 1. Гарантированное удаление временного .rsvx.part при отмене операции (cancel_check)
    src_dir = tmp_path / "cancel_src"
    src_dir.mkdir()
    (src_dir / "doc.txt").write_text("Cancel test payload\n" * 100, encoding="utf-8")
    out_arch = tmp_path / "cancelled.rsvx"
    coord = OneShotBackupCoordinator()
    with pytest.raises(RuntimeError, match="отменена"):
        coord.create_backup(
            source_paths=[str(src_dir)],
            output_archive_path=str(out_arch),
            cancel_check=lambda: True,
        )
    assert not out_arch.exists()
    assert not (tmp_path / "cancelled.rsvx.part").exists()

    # 2. JPEG с ведущими fill-байтами 0xFF перед маркерами по стандарту ITU-T T.81 (B.1.1.2)
    jpeg_with_fill = (
        b"\xFF\xD8"  # SOI
        + b"\xFF\xFF\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"  # APP0 с fill 0xFF
        + b"\xFF\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00"  # SOS с fill 0xFF
        + (b"\x12\x34\xFF\x00\x56\x78\x9A\xFF\xD0\xBC\xDE" * 40)  # Scan с byte-stuffing и RST0
        + b"\xFF\xD9"  # EOI
    )
    comp_scan, recon_box = _jpeg_lossless_forward(jpeg_with_fill)
    assert recon_box != b""
    assert _jpeg_lossless_inverse(comp_scan, recon_box) == jpeg_with_fill

    # 3. Полная верификация Solid-фреймов в verify_archive и обнаружение битового искажения внутри тела фрейма
    valid_arch = tmp_path / "frame_tamper.rsvx"
    coord.create_backup(
        source_paths=[str(src_dir)],
        output_archive_path=str(valid_arch),
        fast_kdf=True,
    )
    rc = RestoreCoordinator()
    sb, tail, cat = rc.verify_archive(str(valid_arch))
    assert tail.total_frames >= 1

    # Искажаем 1 байт внутри сжатого тела первого Solid-фрейма (не трогая Superblock, Catalog и TailSuperblock)
    tampered_bytes = bytearray(valid_arch.read_bytes())
    first_frame_payload_pos = cat.frames[0].byte_offset + SOLID_FRAME_HEADER_SIZE
    tampered_bytes[first_frame_payload_pos] ^= 0x55
    valid_arch.write_bytes(bytes(tampered_bytes))

    with pytest.raises(ValueError):
        rc.verify_archive(str(valid_arch))

    # 4. Защита от Path Traversal в /api/v1/tasks/{id}/simulate-fs-event
    client = TestClient(app)
    tasks = client.get("/api/v1/tasks").json()["tasks"]
    live_task = next(t for t in tasks if t["task_mode"] == "LIVE_CONTINUOUS")
    r_trav = client.post(
        f"/api/v1/tasks/{live_task['id']}/simulate-fs-event",
        json={"event_type": "modified", "dir_rel_path": "../../outside_escape"},
    )
    assert r_trav.status_code == 400


def test_code_review_pass_6_zero_copy_virtual_subchunk_selective_readonly_and_y2106(tmp_path) -> None:
    # 1. Zero-Copy Sub-Chunking: виртуальные файлы внутри .zip ссылаются прямо на SolidFrame контейнера (1 фрейм вместо 2)
    z_dir = tmp_path / "zcopy_src"
    z_dir.mkdir()
    z_file = z_dir / "package.zip"
    inner_text = "Zero-copy virtual sub-chunking inside deconstructed ZIP container!\n" * 80
    with zipfile.ZipFile(z_file, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("docs/manual.txt", inner_text)

    z_arch = tmp_path / "zcopy.rsvx"
    coord = OneShotBackupCoordinator()
    coord.create_backup(source_paths=[str(z_dir)], output_archive_path=str(z_arch), fast_kdf=True)

    rc = RestoreCoordinator()
    _, _, cat, _ = rc.inspect_archive(str(z_arch))
    # Должен быть ровно 1 SolidFrame (CHAIN_10), без дублирующего фрейма VIRTUAL_INNER_INDEX!
    assert len(cat.frames) == 1
    v_entry = next(f for f in cat.files if f.entry_type == "virtual_inner_file")
    assert v_entry.chunks[0].frame_id == cat.frames[0].frame_id

    sel_dest = tmp_path / "zcopy_sel_dest"
    r_sel = rc.restore(
        archive_path=str(z_arch),
        destination_path=str(sel_dest),
        selected_paths=["package.zip!/docs/manual.txt"],
    )
    assert r_sel.restored_files == 1
    assert (sel_dest / "package.zip_contents" / "docs" / "manual.txt").read_text(encoding="utf-8") == inner_text

    # 2. Выборочное восстановление (selected_paths) одного файла внутрь уже существующей read-only (0o555) папки
    ro_src = tmp_path / "ro_sel_src"
    ro_locked = ro_src / "vault"
    ro_locked.mkdir(parents=True)
    (ro_locked / "item.txt").write_text("Vault selective overwrite test\n" * 20, encoding="utf-8")
    os.chmod(ro_locked, 0o555)

    ro_arch = tmp_path / "ro_sel.rsvx"
    ro_dest = tmp_path / "ro_sel_dest"
    try:
        coord.create_backup(source_paths=[str(ro_src)], output_archive_path=str(ro_arch), fast_kdf=True)
        # Полная распаковка создает ro_sel_dest/vault с правами 0o555
        rc.restore(archive_path=str(ro_arch), destination_path=str(ro_dest))
        assert ((ro_dest / "vault").stat().st_mode & 0o777) == 0o555
        # Выборочная распаковка ТОЛЬКО файла vault/item.txt поверх существующей 0o555 папки vault
        r_sub = rc.restore(
            archive_path=str(ro_arch),
            destination_path=str(ro_dest),
            selected_paths=["vault/item.txt"],
        )
        assert r_sub.restored_files == 1
        assert ((ro_dest / "vault").stat().st_mode & 0o777) == 0o555
    finally:
        os.chmod(ro_locked, 0o755)
        if (ro_dest / "vault").exists():
            os.chmod(ro_dest / "vault", 0o755)

    # 3. Три исходных файла с одинаковым именем И одинаковым именем родительской папки
    f1 = tmp_path / "v1" / "conf" / "app.ini"
    f2 = tmp_path / "v2" / "conf" / "app.ini"
    f3 = tmp_path / "v3" / "conf" / "app.ini"
    for idx, fp in enumerate((f1, f2, f3), start=1):
        fp.parent.mkdir(parents=True)
        fp.write_text(f"instance={idx}\n" * 25, encoding="utf-8")
    tri_arch = tmp_path / "tri.rsvx"
    tri_dest = tmp_path / "tri_dest"
    coord.create_backup(source_paths=[str(f1), str(f2), str(f3)], output_archive_path=str(tri_arch), fast_kdf=True)
    r_tri = rc.restore(archive_path=str(tri_arch), destination_path=str(tri_dest))
    assert r_tri.restored_files == 3

    # 4. 38-битная временная метка в SuperblockHeader (проверка года > 2106 без переполнения uint32)
    future_ns = 5_000_000_000 * 1_000_000_000 + 789_000_000  # ~2128 год + 789 мс
    sb_fut = SuperblockHeader(created_utc_ns=future_ns)
    unpacked_fut = SuperblockHeader.unpack(sb_fut.pack())
    assert unpacked_fut.created_utc_ns == future_ns


def test_code_review_pass_7_fresh_selective_parent_dir_perms_and_cli_verify(tmp_path) -> None:
    import json
    import subprocess

    # 1. При выборочной распаковке одного файла в НОВУЮ пустую папку родительские директории
    # получают свои точные права (0o555) и mtime_ns из каталога архива
    src_d = tmp_path / "p7_src"
    vault_d = src_d / "vault"
    vault_d.mkdir(parents=True)
    (vault_d / "secret.txt").write_text("Selective parent dir metadata test\n" * 20, encoding="utf-8")
    os.chmod(vault_d, 0o555)

    arch_p = tmp_path / "p7.rsvx"
    fresh_dest = tmp_path / "p7_fresh_dest"
    try:
        coord = OneShotBackupCoordinator()
        coord.create_backup(source_paths=[str(src_d)], output_archive_path=str(arch_p), fast_kdf=True)

        rc = RestoreCoordinator()
        r_sel = rc.restore(
            archive_path=str(arch_p),
            destination_path=str(fresh_dest),
            selected_paths=["vault/secret.txt"],
        )
        assert r_sel.restored_files == 1
        assert ((fresh_dest / "vault").stat().st_mode & 0o777) == 0o555

        # 2. Проверка CLI-команды `bin/reserv verify`
        import sys
        proc = subprocess.run(
            [sys.executable, "./bin/reserv", "verify", str(arch_p)],
            capture_output=True,
            text=True,
            check=True,
        )
        ver_json = json.loads(proc.stdout)
        assert ver_json["verified"] is True
        assert ver_json["total_frames"] >= 1
    finally:
        os.chmod(vault_d, 0o755)
        if (fresh_dest / "vault").exists():
            os.chmod(fresh_dest / "vault", 0o755)


def test_code_review_pass_8_colon_filenames_root_slash_selection_and_symlink_escape(tmp_path) -> None:
    from reserv_core.native_bridge import bwt_mtf_forward, bwt_mtf_inverse

    # 1. Периодические строки в BWT + MTF (проверка отсутствия коротких циклов при повторяющихся ротациях)
    for periodic in (b"abababab", b"abaab" * 25, b"x" * 64, b"xyzxyzxyz" * 15):
        enc, pidx = bwt_mtf_forward(periodic)
        assert bwt_mtf_inverse(enc, pidx) == periodic

    # 2. Файлы с двоеточием ':' в имени (ISO-8601 логи Linux/macOS) и папки с '!' на конце ('important!/notes.txt')
    src_col = tmp_path / "colon_src"
    src_col.mkdir()
    if os.name != "nt":
        colon_file = src_col / "audit_2026-10-17T14:30:00Z.log"
        colon_file.write_text("ISO-8601 timestamp filename log entry\n" * 25, encoding="utf-8")
    bang_dir = src_col / "important!"
    bang_dir.mkdir()
    (bang_dir / "notes.txt").write_text("Real folder ending with exclamation mark\n" * 15, encoding="utf-8")

    arch_col = tmp_path / "colon.rsvx"
    dest_col = tmp_path / "colon_dest"
    coord = OneShotBackupCoordinator()
    coord.create_backup(source_paths=[str(src_col)], output_archive_path=str(arch_col), fast_kdf=True)

    rc = RestoreCoordinator()
    # Проверяем также selected_paths=["/"] (должен трактоваться как корень архива, а не пустой фильтр)
    r_col = rc.restore(
        archive_path=str(arch_col),
        destination_path=str(dest_col),
        selected_paths=["/"],
    )
    expected_files = 2 if os.name != "nt" else 1
    assert r_col.restored_files == expected_files
    if os.name != "nt":
        assert (dest_col / "audit_2026-10-17T14:30:00Z.log").read_text(encoding="utf-8") == colon_file.read_text(
            encoding="utf-8"
        )
    assert (dest_col / "important!" / "notes.txt").read_text(encoding="utf-8") == (
        bang_dir / "notes.txt"
    ).read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="Zip-Slip"):
        sanitize_relative_path("C:/Windows/System32/cmd.exe", str(dest_col))

    # 3. Защита от записи через заранее существующий симлинк внутри целевой папки, ведущий наружу
    outside_file = tmp_path / "outside_target.txt"
    outside_file.write_text("outside", encoding="utf-8")
    symlink_in_dest = dest_col / "escape_link.txt"
    os.symlink(outside_file, symlink_in_dest)
    with pytest.raises(ValueError, match="Zip-Slip"):
        sanitize_relative_path("escape_link.txt", str(dest_col))


def test_code_review_pass_9_mseg_incremental_live_crypto_and_api(tmp_path, monkeypatch) -> None:
    import json as _json
    import math
    import struct

    # 1. Multi-file Solid cluster prefiltering (MSEG) for PNG (CHAIN_07), WAV (CHAIN_08), JPEG (CHAIN_06), CSV (CHAIN_03)
    mseg_src = tmp_path / "mseg_src"
    mseg_src.mkdir()
    for idx in range(3):
        (mseg_src / f"img_{idx}.png").write_bytes(_make_valid_png(32 + idx * 4, 32 + idx * 4))
        (mseg_src / f"snd_{idx}.wav").write_bytes(_make_valid_stereo_wav(512 + idx * 128))
        (mseg_src / f"pic_{idx}.jpg").write_bytes(
            b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00"
            + (f"scan_{idx}_".encode("ascii") + b"\x12\xFF\x00\x34") * 80
            + b"\xFF\xD9"
        )
    # Heterogeneous CSVs with different column counts (3 cols vs 5 cols)
    (mseg_src / "a_3cols.csv").write_text(
        "id,name,val\n" + "".join(f"{i},u{i},{i*2}\n" for i in range(60)), encoding="utf-8"
    )
    (mseg_src / "b_5cols.csv").write_text(
        "ts,host,cpu,mem,ok\n" + "".join(f"10:{i:02d},n1,{i},64,1\n" for i in range(60)), encoding="utf-8"
    )

    mseg_arch = tmp_path / "mseg.rsvx"
    mseg_dest = tmp_path / "mseg_restored"
    coord = OneShotBackupCoordinator(solid_frame_size_mb=8, enable_reflate=False, enable_dedup=False)
    bstats = coord.create_backup(source_paths=[str(mseg_src)], output_archive_path=str(mseg_arch), fast_kdf=True)
    assert bstats.total_files == 11

    rc = RestoreCoordinator()
    sb, tail, cat, _ = rc.inspect_archive(str(mseg_arch))
    # Ensure MSEG segmented prefilter engaged in CHAIN_07 / CHAIN_08 / CHAIN_03 Solid frames
    aux_headers = [
        bytes.fromhex(st.get("aux_hex", ""))[:4]
        for cr in cat.chain_recipes
        for st in cr.stages
        if st.get("aux_hex")
    ]
    assert b"MSEG" in aux_headers

    rstats = rc.restore(archive_path=str(mseg_arch), destination_path=str(mseg_dest))
    assert rstats.restored_files == 11
    for p in mseg_src.iterdir():
        assert (mseg_dest / p.name).read_bytes() == p.read_bytes()

    # 2. CS01 binary framing + legacy JSON backward compatibility in ColumnarSplit + fast zero_run
    csv_sample = b"a,b,c\n" + b"".join(f"{i},row_{i},{i*10}\n".encode("utf-8") for i in range(50))
    cs_data, cs_aux = columnar_split_forward(csv_sample)
    assert cs_aux.startswith(b"CS01")
    assert columnar_split_inverse(cs_data, cs_aux) == csv_sample

    legacy_payload = _json.dumps({"cols": ["1\x002", "a\x00b", "x\x00y"], "endings": ["\n", "\n"], "raw_rows": []}).encode("utf-8")
    legacy_aux = _json.dumps({"mode": "delim", "delim": ",", "num_fields": 3, "flags": [0, 0]}).encode("utf-8")
    assert columnar_split_inverse(legacy_payload, legacy_aux) == b"1,a,x\n2,b,y\n"

    zeros = b"ABC" + b"\x00" * 70000 + b"XYZ" + b"\x00" * 300 + b"END"
    z_fwd, z_aux = zero_run_forward(zeros)
    assert zero_run_inverse(z_fwd, z_aux) == zeros

    # 3. Strict cipher_id validation in crypto module
    with pytest.raises(ValueError, match="cipher_id"):
        create_key_hierarchy("pw", cipher_id=99, fast_kdf=True)
    with pytest.raises(ValueError, match="cipher_id"):
        encrypt_frame_payload(99, b"\x00" * 32, 1, b"abc", b"A" * 34)
    with pytest.raises(ValueError, match="cipher_id"):
        decrypt_frame_payload(99, b"\x00" * 32, b"\x00" * 24, b"abc", b"\x00" * 16, b"A" * 34)

    # 4. LiveCompressionSession incremental archiving (1 folder per step, not entire tree) + preemption safety
    inc_root = tmp_path / "inc_live"
    now = time.time()
    for idx in range(1, 5):
        d = inc_root / f"dir_{idx:02d}"
        d.mkdir(parents=True)
        fp = d / f"f_{idx:02d}.txt"
        fp.write_text(f"incremental file {idx}\n" * 30, encoding="utf-8")
        mt = now - (5 - idx) * 3600
        os.utime(fp, (mt, mt))
        os.utime(d, (mt, mt))

    inc_arch = tmp_path / "inc.rsvx"
    inc_gov = ResourceAndIdleGovernor()
    inc_gov.set_simulation_metrics(cpu_pct=15.0, idle_sec=1200.0)
    inc_sess = LiveCompressionSession(
        task_id="inc-live-test",
        source_paths=[str(inc_root)],
        output_archive_path=str(inc_arch),
        governor=inc_gov,
    )
    step1 = inc_sess.step_compress_coldest_folder()
    assert step1["executed"] is True
    assert step1["compressed_dir"] == "dir_01"
    assert step1["backup_stats"]["total_files"] == 1

    # Simulate sudden user activity before step 2 -> preempted cleanly, dir_02 stays queued
    inc_gov.notify_user_activity()
    step2_preempt = inc_sess.step_compress_coldest_folder()
    assert step2_preempt["executed"] is False
    assert inc_sess.queue.peek_coldest().rel_path == "dir_02"

    # Resume idle -> step 2 processes dir_02, archive now holds exactly 2 files
    inc_gov.set_simulation_metrics(cpu_pct=15.0, idle_sec=1200.0)
    step2 = inc_sess.step_compress_coldest_folder()
    assert step2["executed"] is True
    assert step2["compressed_dir"] == "dir_02"
    assert step2["backup_stats"]["total_files"] == 2

    # 5. Server new routes: GET /tasks/{id}/runs, governor clear_simulation, analyze chain_summary
    monkeypatch.setattr(server_module, "storage", TaskStorage(str(tmp_path / "api9.sqlite3")))
    monkeypatch.setattr(server_module, "live_sessions", {})
    with TestClient(app) as client:
        r_clr = client.post("/api/v1/telemetry/governor/simulate", json={"clear_simulation": True})
        assert r_clr.status_code == 200
        assert r_clr.json()["simulation_override"] is None

        r_an = client.post("/api/v1/analyze/preview", json={"target_path": str(mseg_src)})
        assert r_an.status_code == 200
        an_data = r_an.json()
        assert an_data["truncated"] is False
        assert "CHAIN_07" in an_data["chain_summary"]

        t_res = client.post(
            "/api/v1/tasks",
            json={
                "name": "Pass 9 API runs test",
                "task_mode": "ONE_SHOT_MAX",
                "source_paths": [str(mseg_src)],
                "output_archive_path": str(tmp_path / "api9.rsvx"),
            },
        )
        tid = t_res.json()["task"]["id"]
        client.post(f"/api/v1/tasks/{tid}/start")
        r_runs = client.get(f"/api/v1/tasks/{tid}/runs")
        assert r_runs.status_code == 200
        assert len(r_runs.json()["runs"]) == 1


def test_governor_activity_detection_startup_idle_recovery_os_probe_and_ws(tmp_path, monkeypatch) -> None:
    from reserv_core.live_engine import GOV_STATE_ACTIVE_COMPRESSING, GOV_STATE_PAUSED_USER_ACTIVE

    # 1. При инициализации регулятор НЕ должен стартовать в ACTIVE_COMPRESSING
    gov = ResourceAndIdleGovernor()
    try:
        # Изолируем тест от внешнего окружения контейнера/ОС
        monkeypatch.setattr(gov._os_probe, "query_native_idle", lambda: None)
        monkeypatch.setattr(gov._os_probe, "poll_hid_interrupt_activity", lambda: False)

        init_tel = gov.evaluate()
        assert init_tel.state == GOV_STATE_PAUSED_USER_ACTIVE
        assert init_tel.can_compress is False
        assert init_tel.user_idle_sec < 900.0
        assert init_tel.idle_source == "app_activity"

        # 2. Симуляция длительного простоя -> ACTIVE_COMPRESSING, затем notify_user_activity
        # сбрасывает simulation_override (не замораживает _simulated_idle_sec на 0.0 навечно)
        sim_tel = gov.set_simulation_metrics(cpu_pct=15.0, idle_sec=960.0)
        assert sim_tel.state == GOV_STATE_ACTIVE_COMPRESSING
        assert sim_tel.can_compress is True
        assert sim_tel.simulation_override == "active_override"

        act_tel = gov.notify_user_activity(source="browser_ui")
        assert act_tel.state == GOV_STATE_PAUSED_USER_ACTIVE
        assert act_tel.can_compress is False
        assert act_tel.idle_source == "browser_ui"
        assert act_tel.user_idle_sec < 1.0
        assert gov._simulated_idle_sec is None

        # Эмулируем прошествие 910 секунд по monotonic-часам: простой должен естественно набегать
        gov._last_input_ts -= 910.0
        recovered = gov.evaluate()
        assert recovered.state == GOV_STATE_ACTIVE_COMPRESSING
        assert recovered.user_idle_sec >= 910.0

        # Полный сброс симуляции снимает simulation_override
        cleared = gov.set_simulation_metrics(cpu_pct=None, idle_sec=None)
        assert cleared.simulation_override is None

        # 3. Системный детектор ОС сообщает об уменьшении простоя (1000 с -> 0.5 с):
        # регулятор обязан мгновенно вернуться в PAUSED_USER_ACTIVE и зафиксировать источник ОС
        native_values = iter([(1000.0, "linux_x11_xss"), (0.5, "linux_x11_xss")])
        monkeypatch.setattr(gov._os_probe, "query_native_idle", lambda: next(native_values))
        gov.evaluate()  # baseline 1000s
        dropped = gov.evaluate()  # drop to 0.5s
        assert dropped.state == GOV_STATE_PAUSED_USER_ACTIVE
        assert dropped.can_compress is False
        assert dropped.user_idle_sec < 5.0
        assert dropped.idle_source == "linux_x11_xss"
    finally:
        gov.close()

    # 4. REST POST /api/v1/telemetry/activity и WebSocket сообщение user_activity
    monkeypatch.setattr(server_module, "storage", TaskStorage(str(tmp_path / "act.sqlite3")))
    monkeypatch.setattr(server_module, "live_sessions", {})
    orig_probe_query = server_module.global_governor._os_probe.query_native_idle
    orig_probe_hid = server_module.global_governor._os_probe.poll_hid_interrupt_activity
    monkeypatch.setattr(server_module.global_governor._os_probe, "query_native_idle", lambda: None)
    monkeypatch.setattr(server_module.global_governor._os_probe, "poll_hid_interrupt_activity", lambda: False)
    try:
        with TestClient(app) as client:
            client.post("/api/v1/telemetry/governor/simulate", json={"reset_to_eligible": True})
            r_act = client.post("/api/v1/telemetry/activity", json={"source": "browser_ui"})
            assert r_act.status_code == 200
            act_data = r_act.json()
            assert act_data["state"] == GOV_STATE_PAUSED_USER_ACTIVE
            assert act_data["can_compress"] is False
            assert act_data["idle_source"] == "browser_ui"
            assert act_data["user_idle_sec"] < 1.0

            client.post("/api/v1/telemetry/governor/simulate", json={"reset_to_eligible": True})
            with client.websocket_connect("/api/v1/ws/events") as ws:
                first_tick = ws.receive_json()
                assert first_tick["governor"]["state"] == GOV_STATE_ACTIVE_COMPRESSING
                ws.send_json({"type": "user_activity", "source": "browser_ui"})
                next_tick = ws.receive_json()
                assert next_tick["governor"]["state"] == GOV_STATE_PAUSED_USER_ACTIVE
                assert next_tick["governor"]["can_compress"] is False
                assert next_tick["governor"]["idle_source"] == "browser_ui"
    finally:
        monkeypatch.setattr(server_module.global_governor._os_probe, "query_native_idle", orig_probe_query)
        monkeypatch.setattr(server_module.global_governor._os_probe, "poll_hid_interrupt_activity", orig_probe_hid)
        server_module.global_governor.set_simulation_metrics(cpu_pct=None, idle_sec=None)


def test_refresh_fast_path_skips_redundant_disk_init_and_walks(tmp_path, monkeypatch) -> None:
    import reserv_core.storage as storage_module
    from reserv_core.storage import ensure_demo_workspace

    ws_dir = tmp_path / "fast_ws"
    st = TaskStorage(str(ws_dir / "state.sqlite3"))

    makedirs_calls = 0
    orig_makedirs = storage_module.os.makedirs

    def counted_makedirs(*args, **kwargs):
        nonlocal makedirs_calls
        makedirs_calls += 1
        return orig_makedirs(*args, **kwargs)

    monkeypatch.setattr(storage_module.os, "makedirs", counted_makedirs)

    # 1. Первый вызов создает воркспейс и маркер `.demo_workspace_ready`
    p1 = ensure_demo_workspace(str(ws_dir), st)
    assert Path(ws_dir / ".demo_workspace_ready").is_file()
    first_makedirs = makedirs_calls
    assert first_makedirs > 20

    # 2. Повторный вызов (имитация «Обновить») не делает лишних makedirs/обходов
    makedirs_calls = 0
    p2 = ensure_demo_workspace(str(ws_dir), st)
    assert p2["corpus_dir"] == p1["corpus_dir"]
    assert makedirs_calls == 0

    # 3. GET /api/v1/tasks по умолчанию не запускает scan_roots (live_sessions не создаются при обновлении)
    monkeypatch.setattr(server_module, "storage", st)
    monkeypatch.setattr(server_module, "live_sessions", {})
    monkeypatch.setattr(server_module, "WORKSPACE_DATA_DIR", str(ws_dir))
    monkeypatch.setattr(server_module, "demo_paths", p2)

    client = TestClient(app)
    r_ov = client.get("/api/v1/system/overview")
    assert r_ov.status_code == 200
    assert makedirs_calls == 0

    r_tasks = client.get("/api/v1/tasks")
    assert r_tasks.status_code == 200
    assert len(r_tasks.json()["tasks"]) == 2
    assert server_module.live_sessions == {}

    r_tasks_full = client.get("/api/v1/tasks?include_live_status=true")
    assert r_tasks_full.status_code == 200
    live_t = next(t for t in r_tasks_full.json()["tasks"] if t["task_mode"] == "LIVE_CONTINUOUS")
    assert live_t["live_status"]["total_directories"] >= 80


def test_force_compress_lever_bypasses_and_restores_governor_conditions(tmp_path, monkeypatch) -> None:
    from reserv_core.live_engine import GOV_STATE_PAUSED_USER_ACTIVE

    st = TaskStorage(str(tmp_path / "force_lever.sqlite3"))
    monkeypatch.setattr(server_module, "storage", st)
    monkeypatch.setattr(server_module, "live_sessions", {})
    monkeypatch.setattr(server_module, "task_progress", {})
    orig_probe_query = server_module.global_governor._os_probe.query_native_idle
    orig_probe_hid = server_module.global_governor._os_probe.poll_hid_interrupt_activity
    monkeypatch.setattr(server_module.global_governor._os_probe, "query_native_idle", lambda: None)
    monkeypatch.setattr(server_module.global_governor._os_probe, "poll_hid_interrupt_activity", lambda: False)

    live_dir = tmp_path / "live_src"
    (live_dir / "cold_folder").mkdir(parents=True)
    f1 = live_dir / "cold_folder" / "a.txt"
    f1.write_text("Force lever test payload\n" * 40, encoding="utf-8")
    out_rsvx = tmp_path / "force_out.rsvx"

    try:
        # Гарантируем, что условия Governor НЕ выполнены (пользователь активен)
        tel = server_module.global_governor.notify_user_activity(source="test_force_lever")
        assert tel.state == GOV_STATE_PAUSED_USER_ACTIVE
        assert tel.can_compress is False

        client = TestClient(app)
        created = client.post(
            "/api/v1/tasks",
            json={
                "name": "Force lever live task",
                "task_mode": "LIVE_CONTINUOUS",
                "source_paths": [str(live_dir)],
                "output_archive_path": str(out_rsvx),
            },
        )
        assert created.status_code == 200
        task = created.json()["task"]
        assert task["force_compress"] is False
        tid = task["id"]

        # При выключенном рычаге шаг откладывается из-за активности пользователя
        step_blocked = client.post(f"/api/v1/tasks/{tid}/step-coldest")
        assert step_blocked.status_code == 200
        assert step_blocked.json()["executed"] is False

        # Включаем рычаг принудительного сжатия — сжатие должно пойти немедленно без ожидания условий
        on_resp = client.post(f"/api/v1/tasks/{tid}/force-compress", json={"force_compress": True})
        assert on_resp.status_code == 200
        on_task = on_resp.json()["task"]
        assert on_task["force_compress"] is True
        assert on_task["status"] == "ACTIVE_MONITORING"

        # Ждем, пока фоновый воркер сожмет папку без ожидания 15 минут простоя
        deadline = time.monotonic() + 8.0
        sess = server_module.live_sessions[tid]
        while time.monotonic() < deadline:
            if sess.batches_completed >= 1 and out_rsvx.is_file():
                break
            time.sleep(0.05)
        assert sess.batches_completed >= 1
        assert out_rsvx.is_file()
        assert st.get_task(tid)["force_compress"] is True

        # Проверяем наличие маркера возможностей в system/overview и работу альтернативных маршрутов
        ov_resp = client.get("/api/v1/system/overview")
        assert ov_resp.status_code == 200
        assert "force_compress_lever" in (ov_resp.json().get("api_features") or [])

        # Выключаем рычаг через PUT и снова включаем через POST /api/v1/tasks/force-compress
        put_off = client.put(f"/api/v1/tasks/{tid}/force-compress", json={"force_compress": False})
        assert put_off.status_code == 200
        assert put_off.json()["task"]["force_compress"] is False

        body_on = client.post("/api/v1/tasks/force-compress", json={"task_id": tid, "force_compress": True})
        assert body_on.status_code == 200
        assert body_on.json()["task"]["force_compress"] is True
        # Выключаем рычаг — возвращаемся к обычным условиям Governor
        off_resp = client.patch(f"/api/v1/tasks/{tid}", json={"force_compress": False})
        assert off_resp.status_code == 200
        assert off_resp.json()["task"]["force_compress"] is False
        assert sess.force_bypass_governor is False

        # Добавляем новый файл при активном пользователе: сжатие не должно запускаться автоматически
        f2 = live_dir / "cold_folder" / "b.txt"
        f2.write_text("Second file waiting for governor\n" * 30, encoding="utf-8")
        sess.rescan_filesystem()
        step_after_off = client.post(f"/api/v1/tasks/{tid}/step-coldest")
        assert step_after_off.status_code == 200
        assert step_after_off.json()["executed"] is False

        # Как только условия Governor выполнены, сжатие снова разрешено
        server_module.global_governor.set_simulation_metrics(cpu_pct=15.0, idle_sec=1000.0)
        step_eligible = client.post(f"/api/v1/tasks/{tid}/step-coldest")
        assert step_eligible.status_code == 200
        assert step_eligible.json()["executed"] is True
    finally:
        if "tid" in locals():
            client.post(f"/api/v1/tasks/{tid}/pause")
            client.delete(f"/api/v1/tasks/{tid}")
        monkeypatch.setattr(server_module.global_governor._os_probe, "query_native_idle", orig_probe_query)
        monkeypatch.setattr(server_module.global_governor._os_probe, "poll_hid_interrupt_activity", orig_probe_hid)
        server_module.global_governor.set_simulation_metrics(cpu_pct=None, idle_sec=None)

