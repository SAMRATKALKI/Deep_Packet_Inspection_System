import os, uuid, subprocess, shutil
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

ENGINE = os.environ.get("DPI_ENGINE", r"D:\deep packet inspection\Packet_analyzer\dpi_engine.exe")
WORK = Path(os.environ.get("DPI_WORK", r"D:\deep packet inspection\Packet_analyzer\work"))
WORK.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="DPI Network Intelligence API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

analyses = {}

@app.post("/api/analyses")
async def create_analysis(file: UploadFile = File(...)):
    if not file.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(400, "Unsupported file type")
    aid = str(uuid.uuid4())
    d = WORK / aid
    d.mkdir(parents=True, exist_ok=True)
    src = d / file.filename
    with open(src, "wb") as f:
        shutil.copyfileobj(file.file, f)
    analyses[aid] = {"status": "ANALYZING", "dir": str(d), "file": file.filename, "error": None}
    try:
        env = dict(os.environ)
        env["PATH"] = r"D:\dpi_mingw64\bin;" + env.get("PATH", "")
        proc = subprocess.run([ENGINE, "analyze", str(src), "--output", str(d)],
                             check=True, capture_output=True, text=True, timeout=600,
                             cwd=str(Path(ENGINE).parent), env=env)
        analyses[aid]["status"] = "COMPLETED"
        analyses[aid]["stdout"] = proc.stdout
    except subprocess.CalledProcessError as e:
        analyses[aid]["status"] = "FAILED"
        analyses[aid]["error"] = (e.stderr or e.stdout or "engine failed").strip()[:2000]
    except Exception as e:
        analyses[aid]["status"] = "FAILED"
        analyses[aid]["error"] = str(e)
    return {"id": aid, "status": analyses[aid]["status"]}

@app.get("/api/analyses/{aid}")
def get_status(aid: str):
    a = analyses.get(aid)
    if not a: raise HTTPException(404, "not found")
    return {"id": aid, "status": a["status"], "error": a["error"], "filename": a["file"]}

@app.get("/api/analyses/{aid}/report")
def get_report(aid: str):
    a = analyses.get(aid)
    if not a: raise HTTPException(404, "not found")
    if a["status"] != "COMPLETED": raise HTTPException(409, a["status"])
    p = Path(a["dir"]) / (Path(a["file"]).stem + "_report.json")
    if not p.exists(): raise HTTPException(404, "report missing")
    import json
    return JSONResponse(json.loads(p.read_text()))

@app.get("/api/analyses/{aid}/download")
def download(aid: str, format: str = "json"):
    a = analyses.get(aid)
    if not a: raise HTTPException(404, "not found")
    if a["status"] != "COMPLETED": raise HTTPException(409, a["status"])
    ext = "json" if format == "json" else "md"
    p = Path(a["dir"]) / (Path(a["file"]).stem + "_report." + ext)
    if not p.exists(): raise HTTPException(404, "report missing")
    return FileResponse(str(p), filename=p.name)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)