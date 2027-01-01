import asyncio
import logging
import os
import re
import shutil
import subprocess
import time
import traceback
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Awaitable, Callable, Literal

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("dpi.backend")


ROOT = Path(__file__).resolve().parents[1]


def _default_engine() -> Path:
    if os.name == "nt":
        candidates = [
            ROOT / "dpi_engine.exe",
            ROOT / "build" / "dpi_offline_analyzer.exe",
            ROOT / "build" / "dpi_engine.exe",
            ROOT / "build2" / "dpi_engine.exe",
            ROOT / "dpi_engine_cb.exe",
        ]
    else:
        candidates = [
            ROOT / "build-linux" / "dpi_offline_analyzer",
            ROOT / "build" / "dpi_offline_analyzer",
            ROOT / "build" / "dpi_engine",
            ROOT / "dpi_engine",
            ROOT / "dpi_engine.exe",
        ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


ENGINE = Path(
    os.environ.get(
        "DPI_ENGINE",
        str(_default_engine()),
    )
).expanduser().resolve()

if os.name == "nt":
    for _p in (r"C:\MinGW\bin", r"D:\dpi_mingw64\bin"):
        if Path(_p).is_dir() and _p not in os.environ.get("PATH", ""):
            os.environ["PATH"] = _p + os.pathsep + os.environ.get("PATH", "")

WORK = Path(
    os.environ.get(
        "DPI_WORK",
        str(ROOT / "work"),
    )
).expanduser().resolve()

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
UPLOAD_CHUNK_BYTES = 1024 * 1024
ANALYSIS_TIMEOUT_SECONDS = 600


def _positive_env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        logger.warning("Invalid %s=%r; using default %s", name, raw, default)
        return default
    if value <= 0:
        logger.warning("Non-positive %s=%r; using default %s", name, raw, default)
        return default
    return value


RETENTION_SECONDS = _positive_env_float("DPI_RETENTION_HOURS", 24.0) * 3600.0
CLEANUP_INTERVAL_SECONDS = _positive_env_float(
    "DPI_CLEANUP_INTERVAL_SECONDS", 3600.0
)
ACTIVE_STATUSES = frozenset({"UPLOADING", "QUEUED", "ANALYZING"})
UUID_DIR_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

WORK.mkdir(parents=True, exist_ok=True)

allowed_origins = [
    origin.strip()
    for origin in os.environ.get("DPI_ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]
# Allow local file:// origins (browsers send Origin: null).
if "null" not in allowed_origins:
    allowed_origins.append("null")

analyses: dict[str, dict] = {}
analysis_lock = asyncio.Lock()
analysis_semaphore = asyncio.Semaphore(1)
analysis_tasks: set[asyncio.Task] = set()

# Stage 2 – storage management state.
storage_lock = asyncio.Lock()
active_downloads: dict[str, int] = {}
cleanup_task: asyncio.Task | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global cleanup_task
    logger.info(
        "Storage management configured: work_dir=%s retention_hours=%.4f cleanup_interval_seconds=%.2f",
        WORK,
        RETENTION_SECONDS / 3600.0,
        CLEANUP_INTERVAL_SECONDS,
    )
    cleanup_task = asyncio.create_task(_cleanup_loop(), name="dpi-storage-cleanup")
    try:
        yield
    finally:
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass
        except Exception:
            logger.exception("Storage cleanup task exited with an error")
        finally:
            cleanup_task = None
        logger.info("Storage cleanup task stopped")


app = FastAPI(title="DPI Network Intelligence API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


def get_analysis_or_404(aid: str) -> dict:
    analysis = analyses.get(aid)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve()
    except OSError:
        return None


def _is_within_work(path: Path) -> bool:
    """True only for paths strictly inside the configured WORK directory."""
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return resolved != WORK and WORK in resolved.parents


def _is_managed_analysis_dir(path: Path) -> bool:
    """Only UUID-named, non-symlink directories directly under WORK are managed."""
    if not UUID_DIR_RE.fullmatch(path.name):
        return False
    if path.is_symlink():
        return False
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return resolved != WORK and resolved.parent == WORK and resolved.is_dir()


def _newest_mtime(directory: Path) -> float:
    """Return newest mtime in a directory tree; skip symlinks."""
    newest = directory.stat().st_mtime
    for root, dirs, files in os.walk(directory, followlinks=False):
        root_path = Path(root)
        dirs[:] = [
            name for name in dirs if not (root_path / name).is_symlink()
        ]
        for name in files:
            entry = root_path / name
            if entry.is_symlink():
                continue
            try:
                newest = max(newest, entry.stat().st_mtime)
            except OSError:
                continue
        for name in dirs:
            entry = root_path / name
            try:
                newest = max(newest, entry.stat().st_mtime)
            except OSError:
                continue
    return newest


class _GuardedFileResponse(FileResponse):
    """FileResponse that releases the active-download guard after streaming ends."""

    def __init__(
        self,
        *args,
        on_complete: Callable[[], Awaitable[None]],
        **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._on_complete = on_complete

    async def __call__(self, scope, receive, send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._on_complete()


async def _release_download(aid: str) -> None:
    async with storage_lock:
        remaining = active_downloads.get(aid, 0) - 1
        if remaining > 0:
            active_downloads[aid] = remaining
        else:
            active_downloads.pop(aid, None)


async def _guarded_file_response(aid: str, path: Path, **kwargs) -> FileResponse:
    async with storage_lock:
        analysis = get_analysis_or_404(aid)
        if analysis["status"] != "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail=f"Analysis status: {analysis['status']}",
            )
        if not _is_within_work(path) or not path.is_file():
            raise HTTPException(status_code=404, detail="Report not found")
        active_downloads[aid] = active_downloads.get(aid, 0) + 1

    try:
        return _GuardedFileResponse(
            path,
            on_complete=lambda: _release_download(aid),
            **kwargs,
        )
    except Exception:
        await _release_download(aid)
        raise


async def _delete_analysis_dir(directory: Path) -> None:
    """Remove a managed directory using a worker thread (safe on Windows)."""
    if not _is_managed_analysis_dir(directory):
        raise RuntimeError(f"Refusing to delete unmanaged path: {directory}")
    await asyncio.to_thread(shutil.rmtree, directory)


async def cleanup_expired_analyses() -> dict[str, int]:
    """Delete expired completed, failed and abandoned analysis directories.

    Only UUID-named direct children of WORK are considered. Active analyses and
    directories with in-flight downloads are never deleted.
    """
    cutoff = time.time() - RETENTION_SECONDS
    deleted = 0
    errors = 0
    skipped_active = 0

    logger.info("Storage cleanup started (cutoff=%.0f, retention=%.0fs)", cutoff, RETENTION_SECONDS)

    async with storage_lock:
        active_ids = {
            aid for aid, item in analyses.items()
            if item["status"] in ACTIVE_STATUSES
        } | set(active_downloads)
        protected_dirs: set[Path] = set()
        for aid in active_ids:
            item = analyses.get(aid)
            if item:
                resolved = _safe_resolve(Path(item["dir"]))
                if resolved is not None:
                    protected_dirs.add(resolved)

        # Tracked completed/failed analyses.
        expired_tracked: list[tuple[str, Path]] = []
        for aid, item in list(analyses.items()):
            if aid in active_ids:
                skipped_active += 1
                continue
            directory = Path(item["dir"])
            if not _is_within_work(directory):
                logger.error("Refusing to clean analysis %s outside WORK: %s", aid, directory)
                continue
            try:
                if _newest_mtime(directory) <= cutoff:
                    expired_tracked.append((aid, directory))
            except OSError as exc:
                errors += 1
                logger.error("Could not inspect analysis %s (%s): %s", aid, directory, exc)

        # Abandoned UUID directories left on disk from crashes/restarts.
        tracked_paths: set[Path] = set()
        for item in analyses.values():
            resolved = _safe_resolve(Path(item["dir"]))
            if resolved is not None:
                tracked_paths.add(resolved)

        expired_orphans: list[Path] = []
        try:
            entries = list(WORK.iterdir())
        except OSError as exc:
            errors += 1
            logger.exception("Could not list WORK directory %s: %s", WORK, exc)
            entries = []

        for entry in entries:
            resolved = _safe_resolve(entry)
            if (
                resolved is None
                or resolved in protected_dirs
                or resolved in tracked_paths
                or not _is_managed_analysis_dir(entry)
            ):
                continue
            try:
                if _newest_mtime(entry) <= cutoff:
                    expired_orphans.append(entry)
            except OSError as exc:
                errors += 1
                logger.error("Could not inspect abandoned directory %s: %s", entry, exc)

        for aid, directory in expired_tracked:
            try:
                await _delete_analysis_dir(directory)
                analyses.pop(aid, None)
                deleted += 1
                logger.info("Deleted expired analysis %s directory: %s", aid, directory)
            except FileNotFoundError:
                analyses.pop(aid, None)
                logger.info("Expired analysis %s directory already absent: %s", aid, directory)
            except Exception:
                errors += 1
                logger.exception("Failed to delete expired analysis %s directory: %s", aid, directory)

        for directory in expired_orphans:
            resolved = _safe_resolve(directory)
            if resolved is not None and resolved in protected_dirs:
                continue
            try:
                await _delete_analysis_dir(directory)
                deleted += 1
                logger.info("Deleted expired abandoned directory: %s", directory)
            except FileNotFoundError:
                logger.info("Expired abandoned directory already absent: %s", directory)
            except Exception:
                errors += 1
                logger.exception("Failed to delete expired abandoned directory: %s", directory)

    logger.info(
        "Storage cleanup finished: deleted=%d errors=%d skipped_active=%d",
        deleted,
        errors,
        skipped_active,
    )
    return {"deleted": deleted, "errors": errors, "skipped_active": skipped_active}


async def _cleanup_loop() -> None:
    while True:
        try:
            await cleanup_expired_analyses()
            await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Unexpected error in storage cleanup loop")
            await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)


def _run_engine(source: Path, directory: Path) -> str:
    """Run the DPI engine synchronously. Returns captured log text."""
    if not ENGINE.is_file():
        raise RuntimeError(f"Analyzer executable not found: {ENGINE}")

    if not os.access(ENGINE, os.X_OK):
        raise RuntimeError(f"Analyzer executable is not executable: {ENGINE}")

    cmd = [
        str(ENGINE),
        "analyze",
        str(source),
        "--output",
        str(directory),
    ]
    logger.info("Running engine: %s", " ".join(cmd))

    try:
        result = subprocess.run(
            cmd,
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=ANALYSIS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
        if isinstance(output, str):
            output = output.encode(errors="replace")
        partial = output.decode(errors="replace")[-4000:]
        try:
            (directory / "engine.log").write_text(partial, errors="replace")
        except Exception:
            pass
        raise RuntimeError(
            f"Analysis exceeded {ANALYSIS_TIMEOUT_SECONDS} seconds"
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Failed to launch analyzer: {exc}") from exc

    log = (result.stdout or b"").decode(errors="replace")[-4000:]
    (directory / "engine.log").write_text(log, errors="replace")

    if result.returncode != 0:
        detail = log.strip() or "(no output)"
        raise RuntimeError(
            f"Analyzer exited with code {result.returncode}: {detail}"
        )

    return log


async def run_analysis(aid: str) -> None:
    analysis = analyses[aid]
    directory = Path(analysis["dir"])
    source = directory / analysis["source"]

    async with analysis_semaphore:
        analysis["status"] = "ANALYZING"
        logger.info("Analysis %s started (%s)", aid, analysis.get("filename"))

        try:
            await asyncio.to_thread(_run_engine, source, directory)

            report_json = directory / "capture_report.json"
            report_md = directory / "capture_report.md"

            if not report_json.is_file() or report_json.stat().st_size == 0:
                raise RuntimeError("Analyzer did not generate a valid JSON report")

            if not report_md.is_file() or report_md.stat().st_size == 0:
                raise RuntimeError("Analyzer did not generate a Markdown report")

            analysis["status"] = "COMPLETED"
            analysis["error"] = None
            logger.info("Analysis %s completed", aid)

        except BaseException as exc:
            error_msg = str(exc).strip() or f"{type(exc).__name__}: (no message)"
            analysis["status"] = "FAILED"
            analysis["error"] = error_msg[:4000]
            log_path = directory / "engine.log"
            try:
                existing = log_path.read_text(errors="replace") if log_path.is_file() else ""
                if not existing.strip():
                    log_path.write_text(
                        f"Analysis failed: {error_msg}\n\n{traceback.format_exc()}",
                        errors="replace",
                    )
            except Exception:
                pass
            logger.exception("Analysis %s failed: %s", aid, error_msg)
            if not isinstance(exc, Exception):
                return


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "engine": str(ENGINE),
        "engine_exists": ENGINE.is_file(),
        "engine_executable": ENGINE.is_file() and os.access(ENGINE, os.X_OK),
        "work_dir": str(WORK),
        "retention_hours": RETENTION_SECONDS / 3600.0,
        "cleanup_interval_seconds": CLEANUP_INTERVAL_SECONDS,
        "cleanup_running": cleanup_task is not None and not cleanup_task.done(),
    }


@app.post("/api/analyses")
async def create_analysis(file: UploadFile = File(...)):
    original_name = (file.filename or "capture.pcap").replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(original_name).suffix.lower()

    if suffix not in {".pcap", ".pcapng"}:
        raise HTTPException(
            status_code=400,
            detail="Only .pcap and .pcapng files are supported",
        )

    aid = str(uuid.uuid4())
    directory = WORK / aid
    source_name = f"capture{suffix}"
    source = directory / source_name

    async with analysis_lock:
        if any(
            item["status"] in {"UPLOADING", "QUEUED", "ANALYZING"}
            for item in analyses.values()
        ):
            raise HTTPException(
                status_code=429,
                detail="Another analysis is already active. Try again later.",
            )

        directory.mkdir(parents=True, exist_ok=False)
        analyses[aid] = {
            "status": "UPLOADING",
            "dir": str(directory),
            "source": source_name,
            "filename": original_name,
            "error": None,
            "created_at": time.time(),
        }

    total_bytes = 0

    try:
        with source.open("wb") as destination:
            while True:
                chunk = await file.read(UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break

                total_bytes += len(chunk)

                if total_bytes > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Upload exceeds the 100 MiB limit",
                    )

                destination.write(chunk)

        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")

        analyses[aid]["status"] = "QUEUED"
        logger.info("Analysis %s queued for %s (%s bytes)", aid, original_name, total_bytes)

        task = asyncio.create_task(run_analysis(aid))
        analysis_tasks.add(task)
        task.add_done_callback(analysis_tasks.discard)

        return {
            "id": aid,
            "status": "QUEUED",
            "filename": original_name,
            "size_bytes": total_bytes,
        }

    except Exception:
        analyses.pop(aid, None)
        shutil.rmtree(directory, ignore_errors=True)
        raise

    finally:
        await file.close()


@app.get("/api/analyses/{aid}")
async def get_status(aid: str):
    analysis = get_analysis_or_404(aid)

    return {
        "id": aid,
        "status": analysis["status"],
        "error": analysis["error"],
        "filename": analysis["filename"],
    }


@app.get("/api/analyses/{aid}/report")
async def get_report(aid: str):
    analysis = get_analysis_or_404(aid)
    report = Path(analysis["dir"]) / "capture_report.json"
    return await _guarded_file_response(aid, report, media_type="application/json")


@app.get("/api/analyses/{aid}/download")
async def download(
    aid: str,
    format: Literal["json", "md"] = "json",
):
    analysis = get_analysis_or_404(aid)
    extension = "json" if format == "json" else "md"
    report = Path(analysis["dir"]) / f"capture_report.{extension}"
    return await _guarded_file_response(aid, report, filename=report.name)


FRONTEND_DIST = ROOT / "frontend" / "dist"
if (FRONTEND_DIST / "index.html").is_file():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")
    logger.info("Serving frontend from %s", FRONTEND_DIST)
else:
    logger.info("Frontend dist not found at %s (API-only mode)", FRONTEND_DIST)
