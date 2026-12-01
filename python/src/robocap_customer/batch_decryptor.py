from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Literal

from robocap_decryption_sdk.io.mp4_cenc import CencMp4Metadata
from robocap_decryption_sdk.services.decrypt_cenc import decrypt_cenc_mp4
from robocap_decryption_sdk.services.decrypt_mcap import McapVerification, decrypt_mcap

from robocap_customer import console
from robocap_customer.conflict_resolver import ConflictResolver
from robocap_customer.error_mapper import (
    MSG_MCAP_REPAIRED,
    MSG_MCAP_VERIFIED,
    MSG_OUTPUT_PERM,
    to_message,
)
from robocap_customer.output_renamer import target_cenc_path


@dataclass
class FileOutcome:
    mp4_path: Path
    status: Literal["ok", "skipped", "failed"]
    message: str | None = None


@dataclass
class BatchResult:
    total: int
    succeeded: int
    failed: int
    skipped: int
    outcomes: list[FileOutcome] = field(default_factory=list)


_MCAP_VERIFICATION_MESSAGES = {
    McapVerification.AUTHENTICATED: MSG_MCAP_VERIFIED,
    McapVerification.REPAIRED: MSG_MCAP_REPAIRED,
    McapVerification.TAIL_UNAUTHENTICATED: MSG_MCAP_REPAIRED,
}


def is_mcap_path(path: Path) -> bool:
    return path.suffix.lower() == ".mcap"


def _decrypt_one(
    path: Path,
    *,
    private_pem: bytes,
    per_dir: Path,
    metadata: CencMp4Metadata | None,
    vault_root: Path,
    session_device_id: str | None,
    progress: Callable[[int], None] | None = None,
) -> str | None:
    """Decrypt one MP4 or MCAP; for MCAP returns what its verification covered.

    progress receives the input bytes processed so far (MCAP only: per chunk).
    """
    if is_mcap_path(path):
        result = decrypt_mcap(
            path,
            private_pem,
            per_dir,
            sdk_root=vault_root,
            session_device_id=session_device_id,
            progress=progress,
        )
        return _MCAP_VERIFICATION_MESSAGES[result.verification]
    decrypt_cenc_mp4(
        path,
        private_pem,
        per_dir,
        metadata=metadata,
        sdk_root=vault_root,
        session_device_id=session_device_id,
    )
    return None


def _emit_progress(
    index: int,
    total: int,
    message: str,
    progress_fn: Callable[[int, int, str], None] | None,
) -> None:
    if progress_fn is not None:
        progress_fn(index, total, message)
    else:
        console.progress(index, total, message)


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


class BatchProgress:
    """Progress of one batch across parallel workers: files completed and input bytes processed.

    progress_fn(completed_files, total_files, message) reports file events, the message starting
    with the file name. bytes_fn(done_bytes, total_bytes) reports processed input bytes: MCAP per
    chunk, any other file (MP4, failed, skipped) all at once when it is finished. Both counts only
    grow, and calls are serialized, so a consumer never sees an older value after a newer one.
    bytes_fn is called at most every `interval` seconds, plus at the start and after each file.
    """

    def __init__(
        self,
        paths: list[Path],
        progress_fn: Callable[[int, int, str], None] | None,
        bytes_fn: Callable[[int, int], None] | None,
        *,
        interval: float = 0.5,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock = Lock()
        self._sizes = {path: _file_size(path) for path in paths}
        self._done = dict.fromkeys(self._sizes, 0)
        self._done_total = 0
        self._progress_fn = progress_fn
        self._bytes_fn = bytes_fn
        self._interval = interval
        self._clock = clock
        self._last_bytes_emit: float | None = None
        self.total_files = len(paths)
        self.total_bytes = sum(self._sizes.values())
        self.completed = 0

    @property
    def done_bytes(self) -> int:
        return self._done_total

    def start(self) -> None:
        with self._lock:
            self._emit_bytes(force=True)

    def started(self, path: Path) -> None:
        with self._lock:
            _emit_progress(self.completed, self.total_files, f"{path.name}: Processing…", self._progress_fn)

    def advance(self, path: Path, done: int) -> None:
        with self._lock:
            self._set_done(path, done)
            self._emit_bytes(force=False)

    def file_callback(self, path: Path) -> Callable[[int], None]:
        return lambda done: self.advance(path, done)

    def finished(self, path: Path, message: str) -> None:
        with self._lock:
            self._set_done(path, self._sizes.get(path, 0))
            self.completed += 1
            _emit_progress(self.completed, self.total_files, f"{path.name}: {message}", self._progress_fn)
            self._emit_bytes(force=True)

    def _set_done(self, path: Path, done: int) -> None:
        size = self._sizes.get(path, 0)
        value = max(self._done.get(path, 0), min(done, size))
        self._done_total += value - self._done.get(path, 0)
        self._done[path] = value

    def _emit_bytes(self, *, force: bool) -> None:
        if self._bytes_fn is None:
            return
        now = self._clock()
        if not force and self._last_bytes_emit is not None and now - self._last_bytes_emit < self._interval:
            return
        self._last_bytes_emit = now
        self._bytes_fn(self._done_total, self.total_bytes)


def _done_message(verified: str | None) -> str:
    return f"Done. {verified}" if verified else "Done"


def run_batch(
    mp4_paths: list[Path],
    *,
    vault_root: Path,
    private_pem: bytes,
    input_root: Path,
    output_root: Path,
    conflict_resolver: ConflictResolver,
    session_device_id: str | None = None,
    metadata_by_path: dict[Path, CencMp4Metadata] | None = None,
    max_workers: int = 1,
    progress_fn: Callable[[int, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    bytes_fn: Callable[[int, int], None] | None = None,
) -> BatchResult:
    """Decrypt a list of MP4 / MCAP files, optionally in parallel.

    progress_fn(completed_files, total_files, message) and bytes_fn(done_bytes, total_bytes)
    report progress; see BatchProgress.
    """
    input_root = input_root.expanduser().resolve()
    output_root = output_root.expanduser().resolve()
    vault_root = vault_root.expanduser().resolve()

    result = BatchResult(
        total=len(mp4_paths),
        succeeded=0,
        failed=0,
        skipped=0,
    )
    progress = BatchProgress(mp4_paths, progress_fn, bytes_fn)
    progress.start()

    jobs: list[tuple[int, Path, Path, CencMp4Metadata | None]] = []
    for index, mp4_path in enumerate(mp4_paths, start=1):
        try:
            relative_parent = mp4_path.parent.relative_to(input_root)
        except ValueError:
            result.failed += 1
            msg = to_message(ValueError("path outside input root"))
            result.outcomes.append(
                FileOutcome(mp4_path=mp4_path, status="failed", message=msg)
            )
            progress.finished(mp4_path, msg)
            continue

        per_dir = output_root / relative_parent
        try:
            per_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            result.failed += 1
            msg = MSG_OUTPUT_PERM
            result.outcomes.append(
                FileOutcome(mp4_path=mp4_path, status="failed", message=msg)
            )
            progress.finished(mp4_path, msg)
            continue
        target = target_cenc_path(mp4_path, per_dir)

        if target.is_file():
            try:
                rel_target = str(target.relative_to(output_root))
            except ValueError:
                rel_target = target.name
            decision = conflict_resolver.resolve(rel_target)
            if decision == "skip":
                result.skipped += 1
                skip_msg = "Target file already exists; skipped."
                result.outcomes.append(
                    FileOutcome(mp4_path=mp4_path, status="skipped", message=skip_msg)
                )
                progress.finished(mp4_path, skip_msg)
                continue

        jobs.append(
            (
                index,
                mp4_path,
                per_dir,
                metadata_by_path.get(mp4_path) if metadata_by_path else None,
            )
        )

    if not jobs:
        return result

    def _decrypt_job(
        job: tuple[int, Path, Path, CencMp4Metadata | None],
    ) -> tuple[Path, bool, str | None]:
        _index, mp4_path, per_dir, metadata = job
        progress.started(mp4_path)
        try:
            verified = _decrypt_one(
                mp4_path,
                private_pem=private_pem,
                per_dir=per_dir,
                metadata=metadata,
                vault_root=vault_root,
                session_device_id=session_device_id,
                progress=progress.file_callback(mp4_path),
            )
            return mp4_path, True, verified
        except Exception as exc:  # reported per file; the batch goes on
            return mp4_path, False, to_message(exc)

    def _record(mp4_path: Path, ok: bool, message: str | None) -> None:
        if ok:
            result.succeeded += 1
            result.outcomes.append(FileOutcome(mp4_path=mp4_path, status="ok", message=message))
            progress.finished(mp4_path, _done_message(message))
        else:
            result.failed += 1
            result.outcomes.append(FileOutcome(mp4_path=mp4_path, status="failed", message=message))
            progress.finished(mp4_path, message or "")

    worker_count = max(1, int(max_workers))
    if worker_count == 1:
        for job in jobs:
            if cancel_check is not None and cancel_check():
                break
            _record(*_decrypt_job(job))
        return result

    lock = Lock()
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        in_flight: dict = {}
        next_job = 0
        cancelled = False

        while True:
            while not cancelled and next_job < len(jobs) and len(in_flight) < worker_count:
                if cancel_check is not None and cancel_check():
                    cancelled = True
                    break
                job = jobs[next_job]
                future = executor.submit(_decrypt_job, job)
                in_flight[future] = job
                next_job += 1

            if not in_flight:
                break

            done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
            for future in done:
                with lock:
                    _record(*future.result())
                in_flight.pop(future, None)

    return result
