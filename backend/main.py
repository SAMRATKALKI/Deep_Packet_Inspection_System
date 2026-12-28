import asyncio
import os
import shutil
import uuid
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse


ROOT = Path(__file__).resolve().parents[1]

if os.name == "nt":
    default_engine = ROOT / "dpi_engine.exe"
else:
    default_engine = ROOT / "build-linux" / "dpi_offline_analyzer"

ENGINE = Path(
    os.environ.get(
        "DPI_ENGINE",
        str(default_engine),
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

WORK.mkdir(parents=True, exist_ok=True)

allowed_origins = [
    origin.strip()
    for origin in os.environ.get(
        "DPI_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]

app = FastAPI(title="DPI Network Intelligence API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

analyses: dict[str, dict] = {}
analysis_lock = asyncio.Lock()
analysis_semaphore = asyncio.Semaphore(1)
analysis_tasks: set[asyncio.Task] = set()


def get_analysis_or_404(aid: str) -> dict:
    analysis = analyses.get(aid)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis


async def run_analysis(aid: str) -> None:
    analysis = analyses[aid]
    directory = Path(analysis["dir"])
    source = directory / analysis["source"]
    log_path = directory / "engine.log"

    async with analysis_semaphore:
        analysis["status"] = "ANALYZING"

        try:
            if not ENGINE.is_file():
                raise RuntimeError(f"Analyzer executable not found: {ENGINE}")

            if not os.access(ENGINE, os.X_OK):
                raise RuntimeError("Analyzer executable is not executable")

            with log_path.open("wb") as log_file:
                process = await asyncio.create_subprocess_exec(
                    str(ENGINE),
                    "analyze",
                    str(source),
                    "--output",
                    str(directory),
                    cwd=str(ROOT),
                    stdout=log_file,
                    stderr=asyncio.subprocess.STDOUT,
                    start_new_session=True,
                )

                try:
                    return_code = await asyncio.wait_for(
                        process.wait(),
                        timeout=ANALYSIS_TIMEOUT_SECONDS,
                    )
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
                    raise RuntimeError(
                        f"Analysis exceeded {ANALYSIS_TIMEOUT_SECONDS} seconds"
                    )

            if return_code != 0:
                log = log_path.read_text(errors="replace")[-4000:]
                raise RuntimeError(
                    f"Analyzer exited with code {return_code}: {log}"
                )

            report_json = directory / "capture_report.json"
            report_md = directory / "capture_report.md"

            if not report_json.is_file() or report_json.stat().st_size == 0:
                raise RuntimeError("Analyzer did not generate a valid JSON report")

            if not report_md.is_file() or report_md.stat().st_size == 0:
                raise RuntimeError("Analyzer did not generate a Markdown report")

            analysis["status"] = "COMPLETED"
            analysis["error"] = None

        except Exception as exc:
            analysis["status"] = "FAILED"
            analysis["error"] = str(exc)[:4000]


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "engine_exists": ENGINE.is_file(),
        "engine_executable": ENGINE.is_file() and os.access(ENGINE, os.X_OK),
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

    if analysis["status"] != "COMPLETED":
        raise HTTPException(
            status_code=409,
            detail=f"Analysis status: {analysis['status']}",
        )

    report = Path(analysis["dir"]) / "capture_report.json"

    if not report.is_file():
        raise HTTPException(status_code=404, detail="JSON report not found")

    return FileResponse(report, media_type="application/json")


@app.get("/api/analyses/{aid}/download")
async def download(
    aid: str,
    format: Literal["json", "md"] = "json",
):
    analysis = get_analysis_or_404(aid)

    if analysis["status"] != "COMPLETED":
        raise HTTPException(
            status_code=409,
            detail=f"Analysis status: {analysis['status']}",
        )

    extension = "json" if format == "json" else "md"
    report = Path(analysis["dir"]) / f"capture_report.{extension}"

    if not report.is_file():
        raise HTTPException(status_code=404, detail="Report not found")

    return FileResponse(report, filename=report.name)
