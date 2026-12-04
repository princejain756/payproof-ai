import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx
import psycopg


def get_dsn() -> str:
    return os.getenv("DATABASE_URL", "postgresql://payproof:payproof@postgres:5432/payproof")


@asynccontextmanager
async def lifespan(app: FastAPI):
    worker_task = None
    if os.getenv("WORKER_MODE", "inline").lower() == "inline":
        from payproof.worker import run_lease_loop
        worker_task = asyncio.create_task(run_lease_loop())
    try:
        yield
    finally:
        if worker_task:
            worker_task.cancel()


app = FastAPI(title="PayProof API", version="0.1.0", lifespan=lifespan)

STATIC_DIR = Path(__file__).resolve().parent / "static"
if (STATIC_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")


@app.get("/")
def root():
    index_file = STATIC_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(str(index_file))
    return {
        "service": "payproof-api-web",
        "status": "ok",
        "worker_mode": os.getenv("WORKER_MODE", "inline"),
    }


@app.get("/health/live")
def health_live():
    return {"status": "alive"}


@app.get("/health/ready")
def health_ready():
    db_ok = False
    pg_trgm = False
    db_err = None
    try:
        with psycopg.connect(get_dsn(), connect_timeout=4) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                db_ok = cur.fetchone()[0] == 1
                try:
                    cur.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
                    conn.commit()
                    pg_trgm = True
                except Exception:
                    conn.rollback()
                    cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm')")
                    pg_trgm = bool(cur.fetchone()[0])
    except Exception as exc:
        db_err = f"{type(exc).__name__}: {str(exc)[:140]}"

    status_code = 200 if db_ok else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "db": "ok" if db_ok else f"error: {db_err}",
            "pg_trgm": pg_trgm,
            "worker_mode": os.getenv("WORKER_MODE", "inline"),
            "llm_configured": bool(os.getenv("OPENAI_API_KEY")),
        },
    )


@app.get("/api/capabilities")
async def capabilities():
    db_ok = False
    pg_trgm = False
    try:
        with psycopg.connect(get_dsn(), connect_timeout=4) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm')")
                pg_trgm = bool(cur.fetchone()[0])
                db_ok = True
    except Exception:
        pass

    worker_mode = os.getenv("WORKER_MODE", "inline").lower()
    worker_health = "inline" if worker_mode == "inline" else "not_checked"
    if worker_mode != "inline":
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                r = await client.get(os.getenv("WORKER_HEALTH_URL", "http://verify-worker:8001/healthz"))
                worker_health = f"http_{r.status_code}"
        except Exception as exc:
            worker_health = f"unreachable:{type(exc).__name__}"

    otlp_status = "not_probed"
    otlp_url = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json")
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.post(otlp_url, json={"resourceSpans": []})
            otlp_status = f"http_{r.status_code}"
    except Exception as exc:
        otlp_status = f"err:{type(exc).__name__}"

    llm_status = "unconfigured"
    api_key = os.getenv("OPENAI_API_KEY", "")
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    if api_key:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.get(f"{base_url}/models", headers={"Authorization": f"Bearer {api_key}"})
                llm_status = f"http_{r.status_code}"
        except Exception as exc:
            llm_status = f"err:{type(exc).__name__}"

    return {
        "db": "ok" if db_ok else "down",
        "pg_trgm": pg_trgm,
        "worker_mode": worker_mode,
        "worker_health": worker_health,
        "llm_base_url": base_url,
        "llm_configured": bool(api_key),
        "llm_probe": llm_status,
        "otlp_ingest": otlp_status,
    }
