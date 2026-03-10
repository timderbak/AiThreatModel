from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import deque
from pathlib import Path
from typing import AsyncGenerator

import structlog
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.models import ScanRequest, ScanResponse, ScanStatus, ThreatModelReport
from app.services.git_service import cleanup_repo, clone_repo
from app.services.scanner_service import collect_file_tree, read_all_source_code
from app.services.threat_service import generate_threat_model

# ── Logging ────────────────────────────────────────────────────────────────────
structlog.configure(
    processors=[
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ]
)
logger = structlog.get_logger(__name__)

# ── App ────────────────────────────────────────────────────────────────────────
app = FastAPI(title="AiThreatModel", version="1.0.0")

# In-memory scan state
scans: dict[str, ScanStatus] = {}

# Simple rate limiting
scan_timestamps: deque[float] = deque()
RATE_WINDOW = 3600


# ── Static files ───────────────────────────────────────────────────────────────
static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def index():
    html_path = static_dir / "index.html"
    return HTMLResponse(content=html_path.read_text())


@app.get("/health")
async def health():
    return {"status": "ok"}


# ── Rate limiter ───────────────────────────────────────────────────────────────
def _check_rate_limit() -> None:
    now = time.time()
    while scan_timestamps and scan_timestamps[0] < now - RATE_WINDOW:
        scan_timestamps.popleft()
    if len(scan_timestamps) >= settings.max_scans_per_hour:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Maximum {settings.max_scans_per_hour} scans per hour.",
        )
    scan_timestamps.append(now)


# ── Background pipeline ────────────────────────────────────────────────────────
def _update(scan_id: str, status: str, progress: int, message: str) -> None:
    scans[scan_id].status = status  # type: ignore[assignment]
    scans[scan_id].progress = progress
    scans[scan_id].message = message
    logger.info("scan_progress", scan_id=scan_id, status=status, progress=progress)


def _run_pipeline(scan_id: str, request: ScanRequest) -> None:
    """Blocking pipeline — runs in a thread pool executor."""
    repo_paths: list[Path] = []
    try:
        total_urls = len(request.github_urls)
        file_trees: list[str] = []
        source_codes: list[str] = []
        repo_labels: list[str] = []

        for i, url in enumerate(request.github_urls):
            label = url.rstrip("/").split("/")[-1]
            repo_labels.append(label)

            progress_base = int(5 + (i * 30 / total_urls))
            _update(scan_id, "cloning", progress_base, f"Клонирование {label}... ({i+1}/{total_urls})")
            repo_path = clone_repo(url)
            repo_paths.append(repo_path)

            progress_read = int(20 + (i * 30 / total_urls))
            _update(scan_id, "reading", progress_read, f"Чтение исходного кода {label}... ({i+1}/{total_urls})")

            tree = collect_file_tree(repo_path)
            file_trees.append(tree)

            code = read_all_source_code(repo_path)
            source_codes.append(code)

        # Analyze with Claude
        _update(scan_id, "analyzing", 60, "ИИ анализирует код и строит модель угроз...")
        report = generate_threat_model(
            file_trees=file_trees,
            source_codes=source_codes,
            app_description=request.app_description,
            repo_labels=repo_labels,
            api_key=settings.anthropic_api_key,
            language=request.language,
        )

        scans[scan_id].result = report
        _update(scan_id, "done", 100, "Модель угроз готова!")

    except ValueError as e:
        scans[scan_id].status = "error"
        scans[scan_id].error = str(e)
        scans[scan_id].message = str(e)
        logger.warning("scan_error", scan_id=scan_id, error=str(e))
    except (TimeoutError, RuntimeError) as e:
        scans[scan_id].status = "error"
        scans[scan_id].error = str(e)
        scans[scan_id].message = str(e)
        logger.error("scan_error", scan_id=scan_id, error=str(e))
    except Exception as e:
        msg = f"Unexpected error: {e}"
        scans[scan_id].status = "error"
        scans[scan_id].error = msg
        scans[scan_id].message = msg
        logger.exception("scan_unexpected_error", scan_id=scan_id)
    finally:
        for rp in repo_paths:
            cleanup_repo(rp)


# ── Endpoints ──────────────────────────────────────────────────────────────────
@app.post("/api/scan", response_model=ScanResponse)
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    _check_rate_limit()

    scan_id = str(uuid.uuid4())
    scans[scan_id] = ScanStatus(status="pending", progress=0, message="Queued")

    loop = asyncio.get_event_loop()
    background_tasks.add_task(
        loop.run_in_executor, None, _run_pipeline, scan_id, request
    )

    logger.info("scan_started", scan_id=scan_id, urls=request.github_urls)
    return ScanResponse(scan_id=scan_id)


@app.get("/api/scan/{scan_id}")
async def stream_scan_status(scan_id: str):
    """SSE endpoint for live progress updates."""
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")

    async def event_generator() -> AsyncGenerator[str, None]:
        while True:
            status = scans.get(scan_id)
            if status is None:
                yield f"data: {json.dumps({'error': 'Scan not found'})}\n\n"
                break

            payload: dict = {
                "status": status.status,
                "progress": status.progress,
                "message": status.message,
            }
            if status.error:
                payload["error"] = status.error
            if status.result:
                payload["result"] = status.result.model_dump()

            yield f"data: {json.dumps(payload)}\n\n"

            if status.status in ("done", "error"):
                break

            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/scan/{scan_id}/report", response_model=ThreatModelReport)
async def get_report(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    status = scans[scan_id]
    if status.status != "done":
        raise HTTPException(status_code=425, detail=f"Scan not complete yet (status: {status.status})")
    if status.result is None:
        raise HTTPException(status_code=500, detail="Report is missing")
    return status.result
