import os
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from backend.app.core.config import settings


def _wait_and_open_browser(url: str, health_url: str, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=1.5) as resp:
                if resp.status < 500:
                    break
        except Exception:
            time.sleep(0.4)
    webbrowser.open(url)


if __name__ == "__main__":
    # Enforce explicit loopback host for Windows workstations
    os.environ.setdefault("OLLAMA_HOST", settings.OLLAMA_BASE_URL)
    os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")

    app_url = f"http://{settings.HOST}:{settings.PORT}"
    health_url = f"{app_url}/api/health"

    print("=" * 56)
    print(f"   STAARKEN AI v{settings.VERSION} — LOCAL WORKSTATION RUNTIME")
    print("=" * 56)
    print(f"[*] UI URL        : {app_url}")
    print(f"[*] Data Root     : {settings.BASE_DIR}")
    print(f"[*] Ollama Target : {settings.OLLAMA_BASE_URL}")
    print("=" * 56)

    threading.Thread(
        target=_wait_and_open_browser,
        args=(app_url, health_url),
        daemon=True,
    ).start()

    from backend.app.main import app
    uvicorn.run(app, host=settings.HOST, port=settings.PORT)
