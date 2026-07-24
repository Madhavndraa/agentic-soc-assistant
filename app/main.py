import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi import _rate_limit_exceeded_handler

from app.database.client import db_client
from app.api import auth, chat, export
from app.limiter import limiter

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB schema
    logger.info("Application startup: initializing database schema")
    await db_client.init_schema()
    yield
    logger.info("Application shutdown")

app = FastAPI(
    title="SOC AI Assistant",
    version="1.0.0",
    lifespan=lifespan
)

# Priority 10: Rate limiter setup
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

# CORS — allow Streamlit (port 8501) and any local dev origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(auth.router)
app.include_router(chat.router)
app.include_router(export.router)

@app.get("/")
async def root():
    return {"message": "SOC AI Assistant API. Use the Streamlit UI at port 8501 or visit /docs for Swagger."}

@app.get("/api/v1/health")
async def health_check():
    return {"status": "ok", "message": "Agentic AI SOC Assistant is running"}
