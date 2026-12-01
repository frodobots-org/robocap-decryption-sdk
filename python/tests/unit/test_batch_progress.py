"""Batch progress: completed files and processed bytes only grow, also with parallel workers."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from robocap_customer.batch_decryptor import BatchProgress, run_batch
from robocap_customer.conflict_resolver import FixedConflictResolver
from robocap_decryption_sdk import decrypt_mcap
from tests.helpers_mcap import MCAP_DIR, build_mcap_vault, fixture_user_private_pem


@pytest.fixture
def mcap_vault(tmp_path: Path) -> Path:
    return build_mcap_vault(tmp_path / "vault")


def test_decrypt_mcap_reports_bytes_per_chunk(mcap_vault: Path, tmp_path: Path) -> None:
    src = MCAP_DIR / "closed.mcap"
    seen: list[int] = []
    result = decrypt_mcap(src, fixture_user_private_pem(), tmp_path, sdk_root=mcap_vault, progress=seen.append)
    size = src.stat().st_size
    assert seen == sorted(seen), "progress went backwards"
    assert len(seen) == result.chunks + 1          # once per chunk, then the whole file
    assert 0 < seen[0] < size
    assert seen[-1] == size


def test_batch_progress_throttles_caps_and_never_goes_back(tmp_path: Path) -> None:
    a, b = tmp_path / "a.mcap", tmp_path / "b.mp4"
    a.write_bytes(b"x" * 100)
    b.write_bytes(b"y" * 50)
    now = [0.0]
    sent: list[tuple[int, int]] = []
    events: list[tuple[int, int, str]] = []
    progress = BatchProgress(
        [a, b], lambda c, t, m: events.append((c, t, m)), lambda d, t: sent.append((d, t)),
        interval=0.5, clock=lambda: now[0],
    )
    progress.start()
    progress.started(a)
    progress.advance(a, 40)           # within the interval: not sent
    now[0] = 1.0
    progress.advance(a, 30)           # older value: ignored, but the interval passed
    progress.advance(a, 500)          # capped at the file size
    progress.finished(a, "Done")
    progress.finished(b, "Done")      # MP4: all its bytes at once
    assert sent[0] == (0, 150)
    assert [d for d, _ in sent] == sorted(d for d, _ in sent)
    assert sent[-1] == (150, 150)
    assert (40, 150) in sent and (100, 150) in sent
    assert events == [(0, 2, "a.mcap: Processing…"), (1, 2, "a.mcap: Done"), (2, 2, "b.mp4: Done")]


def test_parallel_batch_progress_only_grows_and_ends_at_the_totals(mcap_vault: Path, tmp_path: Path) -> None:
    input_root, output_root = tmp_path / "in", tmp_path / "out"
    input_root.mkdir()
    paths = []
    for i in range(4):
        dst = input_root / f"seg{i}.mcap"
        shutil.copy2(MCAP_DIR / "closed.mcap", dst)
        paths.append(dst)
    tampered = input_root / "tampered.mcap"
    shutil.copy2(MCAP_DIR / "tampered" / "schema_changed.mcap", tampered)
    existing = input_root / "existing.mcap"
    shutil.copy2(MCAP_DIR / "closed.mcap", existing)
    (output_root).mkdir()
    shutil.copy2(MCAP_DIR / "plain.mcap", output_root / "existing.mcap")   # output exists: skipped
    paths += [tampered, existing]
    total_bytes = sum(p.stat().st_size for p in paths)

    events: list[tuple[int, int, str]] = []
    sent: list[tuple[int, int]] = []
    result = run_batch(
        paths,
        vault_root=mcap_vault,
        private_pem=fixture_user_private_pem(),
        input_root=input_root,
        output_root=output_root,
        conflict_resolver=FixedConflictResolver("skip"),
        max_workers=4,
        progress_fn=lambda c, t, m: events.append((c, t, m)),
        bytes_fn=lambda d, t: sent.append((d, t)),
    )
    assert (result.succeeded, result.failed, result.skipped) == (4, 1, 1)

    completed = [c for c, _, _ in events]
    assert completed == sorted(completed) and completed[-1] == 6
    assert all(t == 6 for _, t, _ in events)
    names = {p.name for p in paths}
    assert all(m.split(": ", 1)[0] in names for _, _, m in events)

    done = [d for d, _ in sent]
    assert done == sorted(done), "byte progress went backwards"
    assert sent[0] == (0, total_bytes)
    assert sent[-1] == (total_bytes, total_bytes)
