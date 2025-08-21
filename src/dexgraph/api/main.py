"""Main FastAPI application for DexGraph."""

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import uvicorn

from ..core.database import db
from .routes import projects, analysis, exports, config, vendors
from .websockets import websocket_manager


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager."""
    # Startup
    try:
        db.create_tables()
        print("✓ Database initialized")
    except Exception as e:
        print(f"✗ Database initialization failed: {e}")

    yield

    # Shutdown
    try:
        db.close()
        print("✓ Database connections closed")
    except Exception as e:
        print(f"✗ Database cleanup failed: {e}")


def create_app() -> FastAPI:
    """Create and configure FastAPI application."""
    app = FastAPI(
        title="DexGraph API",
        description="AI-powered security log analysis tool API",
        version="0.1.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        lifespan=lifespan
    )

    # CORS middleware for development
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include API routes
    app.include_router(projects.router, prefix="/api")
    app.include_router(analysis.router, prefix="/api")
    app.include_router(exports.router, prefix="/api")
    app.include_router(config.router, prefix="/api")
    app.include_router(vendors.router, prefix="/api")

    # WebSocket endpoint
    @app.websocket("/ws/analysis/{run_id}")
    async def websocket_endpoint(websocket: WebSocket, run_id: int):
        await websocket_manager.websocket_endpoint(websocket, run_id)

    # Static files and frontend
    frontend_dir = Path(__file__).parent.parent / "frontend" / "dist"
    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir / "static")), name="static")

        @app.get("/", response_class=HTMLResponse)
        async def serve_frontend_root():
            """Serve frontend application root."""
            index_file = frontend_dir / "index.html"
            if index_file.exists():
                return HTMLResponse(content=index_file.read_text(), status_code=200)
            else:
                raise HTTPException(status_code=404, detail="Frontend not built")

        @app.get("/{path:path}", response_class=HTMLResponse)
        async def serve_frontend(path: str = ""):
            """Serve frontend application for client-side routing."""
            # Don't serve frontend for API, WebSocket, or other system routes
            if (path.startswith("api") or path.startswith("ws") or
                path.startswith("docs") or path.startswith("openapi") or
                path.startswith("redoc")):
                raise HTTPException(status_code=404, detail="API endpoint not found")

            index_file = frontend_dir / "index.html"
            if index_file.exists():
                return HTMLResponse(content=index_file.read_text(), status_code=200)
            else:
                raise HTTPException(status_code=404, detail="Frontend not built")
    else:
        @app.get("/")
        async def root():
            """Root endpoint when frontend is not available."""
            return {
                "message": "DexGraph API is running",
                "docs": "/api/docs",
                "redoc": "/api/redoc",
                "frontend": "Not built - run frontend build process"
            }

    return app


def run_server(host: str = "127.0.0.1", port: int = 9000, reload: bool = False):
    """Run the API server."""
    print(f"Starting DexGraph API server on http://{host}:{port}")
    print(f"API Documentation: http://{host}:{port}/api/docs")

    uvicorn.run(
        "dexgraph.api.main:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
        access_log=False
    )


if __name__ == "__main__":
    run_server()
