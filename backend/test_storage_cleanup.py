"""Local tests for Stage 2 – Storage Management.

Run from Packet_analyzer:
    python -m pytest backend/test_storage_cleanup.py -q
"""

import asyncio
import json
import os
import shutil
import tempfile
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TEST_WORK = Path(tempfile.mkdtemp(prefix="dpi_storage_test_"))
TEST_OUTSIDE = Path(tempfile.mkdtemp(prefix="dpi_outside_test_"))

# Configure storage before importing the backend module.
os.environ["DPI_WORK"] = str(TEST_WORK)
os.environ["DPI_RETENTION_HOURS"] = "0.0003"  # ~1.08 seconds
os.environ["DPI_CLEANUP_INTERVAL_SECONDS"] = "0.2"
os.environ["DPI_ENGINE"] = str(ROOT / "dpi_engine.exe")

import backend.main as bm  # noqa: E402


OLD_MTIME = time.time() - 48 * 3600


def _make_dir(parent: Path, name: str, mtime: float = OLD_MTIME) -> Path:
    directory = parent / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "capture.pcap").write_bytes(b"pcap")
    os.utime(directory / "capture.pcap", (mtime, mtime))
    os.utime(directory, (mtime, mtime))
    return directory


@pytest.fixture(autouse=True)
def clean_state():
    bm.analyses.clear()
    bm.active_downloads.clear()
    for entry in TEST_WORK.iterdir():
        if entry.is_dir():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)
    yield
    bm.analyses.clear()
    bm.active_downloads.clear()


def test_configuration_and_work_isolation():
    assert bm.WORK.resolve() == TEST_WORK.resolve()
    assert bm.RETENTION_SECONDS == pytest.approx(0.0003 * 3600)
    assert bm.CLEANUP_INTERVAL_SECONDS == pytest.approx(0.2)
    assert not bm._is_within_work(ROOT)
    assert bm._is_within_work(TEST_WORK / str(uuid.uuid4()))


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
async def test_active_download_blocks_cleanup_until_stream_finishes():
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
async def test_end_to_end_upload_analysis_and_download():
    async with bm.lifespan(bm.app):
        pcap_bytes = (ROOT / "test_dpi3.pcap").read_bytes()

        class FakeUpload:
            filename = "test_dpi3.pcap"
            _data = pcap_bytes

            async def read(self, size=-1):
                data = self._data[:size] if size > 0 else self._data
                self._data = self._data[len(data):]
                return data

            async def close(self):
                pass

        created = await bm.create_analysis(file=FakeUpload())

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
        assert data["packets"] > 0

        download_resp = await bm.download(aid, format="md")
        assert download_resp.status_code == 200
        assert (TEST_WORK / aid / "capture_report.md").stat().st_size > 0
