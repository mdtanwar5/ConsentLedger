"""Demo snapshot backup & restore so judges can repeat live erasure demos cleanly.

Stores a byte-for-byte copy of seed_app's data files inside governance_state/snapshot/
without touching seed_app/app.py or seed_app/seed.py.

Never calls rmtree() on live logs/ or data/ directories so seed_app's log writes never fail;
instead overwrites files atomically (temp copy + os.replace) under lineage._erasure_lock.
"""
import os
import shutil
import tempfile

from . import config
from . import ledger
from . import lineage


def _atomic_copy(src: str, dst: str) -> None:
    d = os.path.dirname(dst)
    os.makedirs(d, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".snap_tmp_", dir=d)
    os.close(fd)
    try:
        shutil.copy2(src, tmp_path)
        os.replace(tmp_path, dst)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def _sync_data_tree(src_root: str, dst_root: str, is_live_restore: bool = False) -> None:
    os.makedirs(dst_root, exist_ok=True)
    src_db = os.path.join(src_root, "shop.db")
    if os.path.exists(src_db):
        dst_db = os.path.join(dst_root, "shop.db")
        for suffix in ("-wal", "-shm"):
            sidecar = dst_db + suffix
            if os.path.exists(sidecar):
                try:
                    os.remove(sidecar)
                except OSError:
                    pass
        _atomic_copy(src_db, dst_db)

    for sub in ("logs", "data"):
        s = os.path.join(src_root, sub)
        d = os.path.join(dst_root, sub)
        if not os.path.exists(s):
            continue
        os.makedirs(d, exist_ok=True)
        for root, dirs, files in os.walk(s):
            rel = os.path.relpath(root, s)
            target_dir = d if rel == "." else os.path.join(d, rel)
            os.makedirs(target_dir, exist_ok=True)
            for fn in files:
                src_file = os.path.join(root, fn)
                dst_file = os.path.join(target_dir, fn)
                _atomic_copy(src_file, dst_file)

    # Clear simulated access log on live restore without deleting the logs/ folder
    if is_live_restore and os.path.exists(config.SIMULATED_ACCESS_LOG_PATH):
        try:
            os.remove(config.SIMULATED_ACCESS_LOG_PATH)
        except OSError:
            pass


def ensure_snapshot() -> bool:
    """Create baseline snapshot on first run only."""
    marker = os.path.join(config.SNAPSHOT_DIR, "shop.db")
    if os.path.exists(marker):
        return False
    _sync_data_tree(config.SEED_APP_DIR, config.SNAPSHOT_DIR, is_live_restore=False)
    return True


def restore_snapshot(actor: str = "demo_operator") -> dict:
    """Restore seed_app/shop.db, logs/, and data/ from baseline snapshot safely under lock."""
    marker = os.path.join(config.SNAPSHOT_DIR, "shop.db")
    if not os.path.exists(marker):
        return {"ok": False, "error": "Baseline snapshot does not exist."}

    with lineage._erasure_lock:
        _sync_data_tree(config.SNAPSHOT_DIR, config.SEED_APP_DIR, is_live_restore=True)

        # Preserve audit ledger & enforce_block setting across demo reset; clear demo state tables
        conn = ledger.get_gov_conn()
        try:
            conn.execute("DELETE FROM retention_notices")
            conn.execute("DELETE FROM retention_state WHERE key != 'enforce_block'")
            conn.execute("DELETE FROM erasure_certificates")
            conn.execute("DELETE FROM breach_incidents")
            conn.execute("DELETE FROM proxy_events")
            conn.execute("DELETE FROM consent_states")
            conn.commit()
        finally:
            conn.close()

    evt = ledger.append_event(
        event_type="demo_reset",
        actor=actor,
        subject_id=config.JUDGING_USER_ID,
        summary="Restored synthetic seed_app data files from baseline snapshot (audit ledger preserved).",
        payload={"restored_from": "governance_state/snapshot", "note": "Audit ledger chain is NOT wiped."},
    )
    return {"ok": True, "ledger_seq": evt["seq"], "message": "Seed data restored. Ledger history preserved."}
