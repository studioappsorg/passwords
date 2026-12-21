"""The Passwords screen: one page (static/), told where the app lives and given StudioHub's bar."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, HTMLResponse, Response

from .config import Settings

router = APIRouter(include_in_schema=False)
STATIC = Path(__file__).parent / "static"
FILES = {"app.js": "text/javascript", "style.css": "text/css", "icon.svg": "image/svg+xml"}


@lru_cache(maxsize=8)
def _index(base: str, mtime: float) -> str:
    tag = (
        f'<base href="{base}/"><script>window.__BASE__={json.dumps(base)}</script>'
        '<script src="/_hub/bar.js" defer></script>'
    )
    return (STATIC / "index.html").read_text(encoding="utf-8").replace("<head>", "<head>" + tag, 1)


def page(settings: Settings) -> HTMLResponse:
    html = _index(settings.base_path, (STATIC / "index.html").stat().st_mtime)
    return HTMLResponse(html, headers={"Cache-Control": "no-cache"})


@router.get("/static/{name}")
def static(name: str) -> Response:
    if name not in FILES:
        return Response(status_code=404)
    return FileResponse(STATIC / name, media_type=FILES[name], headers={"Cache-Control": "no-cache"})


@router.get("/")
@router.get("/people")
def index(request: Request) -> HTMLResponse:
    return page(request.app.state.settings)
