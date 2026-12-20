"""Build a clean portable zip package of ConsentLedger excluding runtime state & secrets.

Excludes:
  - governance_state/ (DB, hmac.key, admin.token, ledger_head.json, snapshot/)
  - __pycache__/, *.pyc, *.pyo, *.key, *.token, *.db-wal, *.db-shm, *.tmp
  - seed_app/logs/access_simulated.log
  - existing *.zip archives
"""
import os
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT_ZIP = os.path.join(ROOT, "ConsentLedger_CyberNex_CB26-071.zip")

EXCLUDE_DIRS = {"governance_state", "__pycache__", ".git"}
EXCLUDE_EXTS = {".pyc", ".pyo", ".key", ".token", ".zip", ".tmp"}
EXCLUDE_SUFFIXES = ("-wal", "-shm")
EXCLUDE_REL_PATHS = {os.path.normpath("seed_app/logs/access_simulated.log")}


def should_exclude(rel_path: str) -> bool:
    norm = os.path.normpath(rel_path)
    if norm in EXCLUDE_REL_PATHS:
        return True
    parts = set(norm.split(os.sep))
    if parts & EXCLUDE_DIRS:
        return True
    base = os.path.basename(norm)
    if base.startswith((".gov_tmp_", ".snap_tmp_")):
        return True
    if any(base.endswith(s) for s in EXCLUDE_SUFFIXES):
        return True
    _, ext = os.path.splitext(base)
    if ext.lower() in EXCLUDE_EXTS:
        return True
    return False


def build_zip() -> int:
    count = 0
    if os.path.exists(OUT_ZIP):
        os.remove(OUT_ZIP)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, ROOT)
                if should_exclude(rel):
                    continue
                zf.write(full, arcname=os.path.join("ps6_seed_app", rel))
                count += 1
    size_kb = os.path.getsize(OUT_ZIP) / 1024
    print(f"Built {OUT_ZIP} ({count} files, {size_kb:.1f} KB)")
    return count


if __name__ == "__main__":
    build_zip()
