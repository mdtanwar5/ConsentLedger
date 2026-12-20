"""Single-command launcher for ConsentLedger (CodeBharat 2026 PS 6).

Starts:
  1. Unmodified seed_app/app.py wrapped to bind LOOPBACK ONLY (default http://127.0.0.1:8000)
  2. ConsentLedger hardened proxy middleware & dashboard (default http://127.0.0.1:8080)

Usage:
    python run.py
"""
import os
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
SEED_APP_DIR = os.path.join(ROOT, "seed_app")


def _port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _detect_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def main() -> None:
    from governance import config

    seed_proc = None
    if not _port_open(config.SEED_APP_HOST, config.SEED_APP_PORT):
        # Launch unmodified seed_app/app.py via a tiny wrapper that binds strictly to SEED_APP_HOST (loopback)
        wrapper = (
            "import sys; sys.path.insert(0, '.'); import app; "
            "from http.server import HTTPServer; "
            f"print('Seed app (loopback-only) on http://{config.SEED_APP_HOST}:{config.SEED_APP_PORT}', flush=True); "
            f"HTTPServer(({config.SEED_APP_HOST!r}, {config.SEED_APP_PORT}), app.H).serve_forever()"
        )
        print(f"Starting unmodified seed_app/app.py (bound to {config.SEED_APP_HOST}:{config.SEED_APP_PORT}) ...")
        seed_proc = subprocess.Popen(
            [sys.executable, "-c", wrapper],
            cwd=SEED_APP_DIR,
        )
        for _ in range(30):
            if _port_open(config.SEED_APP_HOST, config.SEED_APP_PORT):
                break
            time.sleep(0.15)
    else:
        print(f"Detected seed_app already running on http://{config.SEED_APP_HOST}:{config.SEED_APP_PORT}.")

    is_loopback_proxy = config.PROXY_HOST in ("127.0.0.1", "localhost", "::1")
    print(f"This PC:           http://127.0.0.1:{config.PROXY_PORT}/  (or http://localhost:{config.PROXY_PORT}/)")
    if not is_loopback_proxy:
        lan_ip = _detect_lan_ip()
        print(f"[WARNING] GOV_PROXY_HOST={config.PROXY_HOST} exposes ConsentLedger beyond loopback!")
        print(f"[WARNING] Ensure only synthetic demo data is used. Admin token is required for LAN access.")
        if lan_ip != "127.0.0.1":
            print(f"Other PC / Mobile: http://{lan_ip}:{config.PROXY_PORT}/  (same Wi-Fi/LAN)")

    def _cleanup(*_args):
        if seed_proc and seed_proc.poll() is None:
            seed_proc.terminate()
            try:
                seed_proc.wait(timeout=3)
            except Exception:
                seed_proc.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, _cleanup)
    signal.signal(signal.SIGTERM, _cleanup)

    try:
        from governance.server import serve
        serve()
    finally:
        if seed_proc and seed_proc.poll() is None:
            seed_proc.terminate()


if __name__ == "__main__":
    main()
