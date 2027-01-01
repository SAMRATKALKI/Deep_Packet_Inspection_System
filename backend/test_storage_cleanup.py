"""Local tests for Stage 2 – Storage Management.

Run from Packet_analyzer:
    python -m pytest backend/test_storage_cleanup.py -q

Production dependencies are in backend/requirements.txt; install test extras with:
    python -m pip install -r backend/requirements-dev.txt
"""

import asyncio
import json
import os
import shutil
import struct
import tempfile
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = Path(tempfile.mkdtemp(prefix="dpi_storage_test_"))
TEST_OUTSIDE = Path(tempfile.mkdtemp(prefix="dpi_outside_test_"))

# Configure storage before importing the backend module.
os.environ["DPI_WORK"] = str(TEST_WORK)
os.environ["DPI_RETENTION_HOURS"] = "0.0003"  # ~1.08 seconds
os.environ["DPI_CLEANUP_INTERVAL_SECONDS"] = "0.2"
# Let the backend choose its platform-aware engine (or honour an explicit
# DPI_ENGINE override from the deployment environment).
os.environ.pop("DPI_ENGINE", None)

import backend.main as bm  # noqa: E402

assert bm.WORK.resolve() == TEST_WORK.resolve()
assert bm.WORK.resolve() != (ROOT / "work").resolve()

OLD_MTIME = time.time() - 48 * 3600


def pytest_sessionfinish(session, exitstatus):
    """Remove only the isolated temporary directories created by this module."""
    for path in (TEST_WORK, TEST_OUTSIDE):
        shutil.rmtree(path, ignore_errors=True)


def _make_dir(parent: Path, name: str, mtime: float = OLD_MTIME) -> Path:
    directory = parent / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "capture.pcap").write_bytes(b"pcap")
    os.utime(directory / "capture.pcap", (mtime, mtime))
    os.utime(directory, (mtime, mtime))
    return directory


def _build_minimal_pcap(count: int = 2) -> bytes:
    """Build a small, valid classic PCAP with DNS-over-UDP/IPv4/Ethernet frames."""
    global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [global_header]
    for i in range(count):
        dns = (
            struct.pack("!HHHHHH", 0x1234 + i, 0x0100, 1, 0, 0, 0)
            + b"\x07example\x03com\x00"
            + struct.pack("!HH", 1, 1)
        )
        udp = struct.pack("!HHHH", 12345 + i, 53, 8 + len(dns), 0) + dns
        ipv4 = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
            bytes([192, 168, 1, 10]), bytes([8, 8, 8, 8]),
        ) + udp
        ethernet = bytes.fromhex("00112233445566778899aabb0800") + ipv4
        chunks.append(
            struct.pack("<IIII", 1700000000 + i, i * 1000, len(ethernet), len(ethernet))
        )
        chunks.append(ethernet)
    return b"".join(chunks)


class FakeUpload:
    """Minimal UploadFile-compatible in-memory upload."""

    def __init__(self, data: bytes, filename: str = "sample.pcap"):
        self.filename = filename
        self._data = data
        self.closed = False

    async def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunk, self._data = self._data, b""
        else:
            chunk, self._data = self._data[:size], self._data[size:]
        return chunk

    async def close(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def clean_state():
    bm.analyses.clear()
    bm.active_downloads.clear()
    for entry in TEST_WORK.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)
    yield
    bm.analyses.clear()
    bm.active_downloads.clear()


def test_configuration_and_work_isolation(monkeypatch):
    assert bm.WORK.resolve() == TEST_WORK.resolve()
    assert bm.WORK.resolve() != (ROOT / "work").resolve()
    assert bm.ENGINE.resolve() == bm._default_engine().resolve()
    assert bm.RETENTION_SECONDS == pytest.approx(0.0003 * 3600)
    assert bm.CLEANUP_INTERVAL_SECONDS == pytest.approx(0.2)
    assert not bm._is_within_work(ROOT)
    assert bm._is_within_work(TEST_WORK / str(uuid.uuid4()))

    monkeypatch.delenv("DPI_RETENTION_HOURS", raising=False)
    assert bm._positive_env_float("DPI_RETENTION_HOURS", 24.0) == 24.0
    monkeypatch.setenv("DPI_RETENTION_HOURS", "invalid")
    assert bm._positive_env_float("DPI_RETENTION_HOURS", 24.0) == 24.0
    monkeypatch.setenv("DPI_RETENTION_HOURS", "-1")
    assert bm._positive_env_float("DPI_RETENTION_HOURS", 24.0) == 24.0


@pytest.mark.asyncio
async def test_cleanup_deletes_expired_but_protects_active_and_unmanaged():
    active_id = str(uuid.uuid4())
    completed_id = str(uuid.uuid4())
    failed_id = str(uuid.uuid4())

    active_dir = _make_dir(TEST_WORK, active_id)
    completed_dir = _make_dir(TEST_WORK, completed_id)
    failed_dir = _make_dir(TEST_WORK, failed_id)
    orphan_dir = _make_dir(TEST_WORK, str(uuid.uuid4()))
    fresh_orphan = _make_dir(TEST_WORK, str(uuid.uuid4()), mtime=time.time())
    test_subprocess = _make_dir(TEST_WORK, "test_subprocess")
    outside_dir = _make_dir(TEST_OUTSIDE, str(uuid.uuid4()))
    loose_file = TEST_WORK / "loose.pcap"
    loose_file.write_bytes(b"pcap")
    os.utime(loose_file, (OLD_MTIME, OLD_MTIME))

    bm.analyses[active_id] = {
        "status": "ANALYZING", "dir": str(active_dir), "source": "capture.pcap",
        "filename": "a.pcap", "error": None,
    }
    bm.analyses[completed_id] = {
        "status": "COMPLETED", "dir": str(completed_dir), "source": "capture.pcap",
        "filename": "b.pcap", "error": None,
    }
    bm.analyses[failed_id] = {
        "status": "FAILED", "dir": str(failed_dir), "source": "capture.pcap",
        "filename": "c.pcap", "error": "boom",
    }

    result = await bm.cleanup_expired_analyses()

    assert result["errors"] == 0
    assert result["deleted"] == 3
    assert result["skipped_active"] == 1
    assert active_dir.is_dir()
    assert completed_id not in bm.analyses and not completed_dir.exists()
    assert failed_id not in bm.analyses and not failed_dir.exists()
    assert not orphan_dir.exists()
    assert fresh_orphan.is_dir()
    assert test_subprocess.is_dir()
    assert outside_dir.is_dir()
    assert loose_file.is_file()


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["report", "download"])
async def test_active_download_blocks_cleanup_until_stream_finishes(endpoint):
    aid = str(uuid.uuid4())
    directory = _make_dir(TEST_WORK, aid)
    report = directory / "capture_report.json"
    report.write_text('{"packets": 1}')
    os.utime(report, (OLD_MTIME, OLD_MTIME))
    os.utime(directory, (OLD_MTIME, OLD_MTIME))
    bm.analyses[aid] = {
        "status": "COMPLETED", "dir": str(directory), "source": "capture.pcap",
        "filename": "d.pcap", "error": None,
    }

    if endpoint == "report":
        response = await bm.get_report(aid)
    else:
        response = await bm.download(aid, format="json")
    assert bm.active_downloads[aid] == 1

    body_started = asyncio.Event()
    allow_finish = asyncio.Event()

    async def send(message):
        if message["type"] == "http.response.body" and message.get("body"):
            body_started.set()
            await allow_finish.wait()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": [],
        "server": ("test", 80),
        "client": ("test", 123),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    stream_task = asyncio.create_task(response(scope, receive, send))
    await asyncio.wait_for(body_started.wait(), timeout=5)

    during = await bm.cleanup_expired_analyses()
    assert during["deleted"] == 0
    assert report.is_file()
    assert aid in bm.analyses

    allow_finish.set()
    await asyncio.wait_for(stream_task, timeout=5)
    assert aid not in bm.active_downloads

    after = await bm.cleanup_expired_analyses()
    assert after["deleted"] == 1
    assert not directory.exists()
    assert aid not in bm.analyses


def test_managed_dir_rejects_symlink(monkeypatch):
    directory = _make_dir(TEST_WORK, str(uuid.uuid4()))
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == directory)
    assert not bm._is_managed_analysis_dir(directory)


@pytest.mark.asyncio
async def test_symlink_inside_work_is_not_deleted():
    target = _make_dir(TEST_OUTSIDE, str(uuid.uuid4()))
    link = TEST_WORK / str(uuid.uuid4())
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlink creation unavailable on this platform: {exc}")

    result = await bm.cleanup_expired_analyses()

    assert result["deleted"] == 0
    assert link.is_symlink()
    assert target.is_dir()


@pytest.mark.asyncio
async def test_filesystem_errors_are_logged_and_retried(monkeypatch):
    aid = str(uuid.uuid4())
    directory = _make_dir(TEST_WORK, aid)
    bm.analyses[aid] = {
        "status": "COMPLETED", "dir": str(directory), "source": "capture.pcap",
        "filename": "e.pcap", "error": None,
    }

    original_delete = bm._delete_analysis_dir
    calls = {"count": 0}

    async def flaky_delete(path):
        calls["count"] += 1
        if calls["count"] == 1:
            raise OSError("simulated permission error")
        return await original_delete(path)

    monkeypatch.setattr(bm, "_delete_analysis_dir", flaky_delete)

    first = await bm.cleanup_expired_analyses()
    assert first["errors"] == 1
    assert first["deleted"] == 0
    assert directory.is_dir()
    assert aid in bm.analyses

    second = await bm.cleanup_expired_analyses()
    assert second["errors"] == 0
    assert second["deleted"] == 1
    assert not directory.exists()
    assert aid not in bm.analyses


@pytest.mark.asyncio
async def test_tracked_analysis_outside_work_is_refused():
    aid = str(uuid.uuid4())
    outside_dir = _make_dir(TEST_OUTSIDE, aid)
    bm.analyses[aid] = {
        "status": "FAILED", "dir": str(outside_dir), "source": "capture.pcap",
        "filename": "f.pcap", "error": "boom",
    }

    result = await bm.cleanup_expired_analyses()

    assert result["deleted"] == 0
    assert result["errors"] == 0  # logged and skipped, does not abort cleanup
    assert outside_dir.is_dir()
    assert aid in bm.analyses


@pytest.mark.asyncio
async def test_lifespan_starts_and_stops_cleanup_task():
    @asynccontextmanager
    async def run_lifespan():
        async with bm.lifespan(bm.app):
            yield

    async with run_lifespan():
        assert bm.cleanup_task is not None
        assert not bm.cleanup_task.done()
        expired = _make_dir(TEST_WORK, str(uuid.uuid4()))
        for _ in range(30):
            if not expired.exists():
                break
            await asyncio.sleep(0.1)
        assert not expired.exists()

    assert bm.cleanup_task is None


@pytest.mark.asyncio
async def test_upload_validation_and_cleanup_on_failure(monkeypatch):
    with pytest.raises(HTTPException) as exc:
        await bm.create_analysis(file=FakeUpload(b"data", "notes.txt"))
    assert exc.value.status_code == 400

    with pytest.raises(HTTPException) as exc:
        await bm.create_analysis(file=FakeUpload(b"", "empty.pcap"))
    assert exc.value.status_code == 400

    monkeypatch.setattr(bm, "MAX_UPLOAD_BYTES", 10)
    upload = FakeUpload(b"x" * 20, "oversize.pcap")
    with pytest.raises(HTTPException) as exc:
        await bm.create_analysis(file=upload)
    assert exc.value.status_code == 413
    assert upload.closed
    monkeypatch.undo()

    bm.analyses[str(uuid.uuid4())] = {
        "status": "ANALYZING", "dir": str(TEST_WORK / str(uuid.uuid4())),
        "source": "capture.pcap", "filename": "busy.pcap", "error": None,
    }
    with pytest.raises(HTTPException) as exc:
        await bm.create_analysis(file=FakeUpload(_build_minimal_pcap(), "busy.pcap"))
    assert exc.value.status_code == 429

    assert list(TEST_WORK.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.skipif(
    not (bm.ENGINE.is_file() and os.access(bm.ENGINE, os.X_OK)),
    reason="DPI engine binary not available for this platform",
)
async def test_end_to_end_upload_analysis_and_download():
    async with bm.lifespan(bm.app):
        created = await bm.create_analysis(
            file=FakeUpload(_build_minimal_pcap(), "sample.pcap")
        )

        aid = created["id"]
        for _ in range(120):
            status = await bm.get_status(aid)
            if status["status"] in {"COMPLETED", "FAILED"}:
                break
            await asyncio.sleep(0.25)

        assert status["status"] == "COMPLETED", status
        report_resp = await bm.get_report(aid)
        assert report_resp.status_code == 200
        data = json.loads(report_resp.path.read_text())
        assert data["packets"] == 2

        json_dl = await bm.download(aid, format="json")
        assert json_dl.status_code == 200
        md_dl = await bm.download(aid, format="md")
        assert md_dl.status_code == 200
        assert (TEST_WORK / aid / "capture_report.json").stat().st_size > 0
        assert (TEST_WORK / aid / "capture_report.md").stat().st_size > 0
