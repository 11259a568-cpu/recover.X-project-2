#!/usr/bin/env python3
"""
recover.py - automated disaster recovery & rollback CLI.

    python recover.py list                              # snapshots by timestamp + clean/suspect status
    python recover.py verify latest-clean               # download + verify everything, write nothing
    python recover.py restore latest-clean              # roll the directory back (asks to confirm)
    python recover.py restore 20261215T101500123456Z --target ./demo_data --only finance/

Restore pipeline (per file)
---------------------------
  download the EXACT pinned S3 version -> verify ciphertext SHA-256 ->
  AES-256-GCM decrypt (authenticates) -> verify plaintext SHA-256 -> stage in a temp dir.
Only if EVERY file verifies is the target touched: current (encrypted) files are
moved to state/evidence/<timestamp>/ (never deleted) and the verified files are put in place.
The incident is then archived, which tells monitor.py to resume.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import config as cfg
from backup import BackupManager, CloudVault, IntegrityError
from crypto_utils import load_master_key


def load_incident() -> Optional[dict]:
    try:
        return json.loads(cfg.INCIDENT_FILE.read_text())
    except (OSError, ValueError):
        return None


def classify(snap: dict, incident: Optional[dict]) -> str:
    if snap.get("_tampered_versions"):
        note = f" (ignored {snap['_tampered_versions']} tampered version(s))"
    else:
        note = ""
    if incident:
        cutoff = datetime.fromisoformat(incident["first_suspicious_at"])
        if datetime.fromisoformat(snap["created_at"]) >= cutoff:
            return "SUSPECT (taken after first suspicious write)" + note
        return "CLEAN (pre-attack)" + note
    return "VERIFIED" + note


def resolve(mgr: BackupManager, ident: str, incident: Optional[dict]) -> dict:
    snaps = mgr.list_snapshots()
    if not snaps:
        sys.exit("No snapshots found in the cloud bucket.")
    if ident == "latest-clean":
        ok = [s for s in snaps if classify(s, incident).startswith(("CLEAN", "VERIFIED"))]
        if not ok:
            sys.exit("No clean snapshot available.")
        return ok[-1]
    matches = [s for s in snaps if s["snapshot_id"].startswith(ident)]
    if len(matches) != 1:
        sys.exit(f"Snapshot id '{ident}' matched {len(matches)} snapshots.")
    return matches[0]


def make_manager(key_file: Path) -> BackupManager:
    try:
        key = load_master_key(key_file)
    except (OSError, ValueError) as exc:
        sys.exit(f"ERROR: {exc}")
    return BackupManager(CloudVault(), key)


# ------------------------------- commands -------------------------------- #
def cmd_list(args, mgr: BackupManager) -> None:
    incident = load_incident()
    snaps = mgr.list_snapshots()
    if args.json:
        print(json.dumps([{k: v for k, v in s.items() if k != "files"} | {"status": classify(s, incident)}
                          for s in snaps], indent=2))
        return
    if incident:
        print(f"!! Active incident - first suspicious write at {incident['first_suspicious_at']}\n")
    print(f"{'SNAPSHOT ID':<27} {'CREATED (UTC)':<21} {'FILES':>5}  STATUS")
    for s in snaps:
        created = datetime.fromisoformat(s["created_at"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"{s['snapshot_id']:<27} {created:<21} {s['file_count']:>5}  {classify(s, incident)}")
    if not snaps:
        print("(no snapshots)")


def _download_all(mgr: BackupManager, snap: dict, only: Optional[str], stage: Optional[Path]) -> int:
    entries = {r: e for r, e in snap["files"].items() if not only or only in r}
    if not entries:
        sys.exit("Nothing matches --only filter.")
    failures = 0
    for i, (rel, entry) in enumerate(sorted(entries.items()), 1):
        try:
            data = mgr.fetch_and_verify(entry)
            if stage:
                dst = stage / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
                os.utime(dst, (entry["mtime"], entry["mtime"]))
            print(f"  [{i:>3}/{len(entries)}] OK       {rel}")
        except Exception as exc:  # noqa: BLE001 - report every failure, then abort
            failures += 1
            print(f"  [{i:>3}/{len(entries)}] FAILED   {rel}: {exc}")
    return failures


def cmd_verify(args, mgr: BackupManager) -> None:
    snap = resolve(mgr, args.snapshot, load_incident())
    print(f"Verifying snapshot {snap['snapshot_id']} ({snap['file_count']} files) ...")
    bad = _download_all(mgr, snap, args.only, stage=None)
    print("ALL FILES VERIFIED" if not bad else f"{bad} FILE(S) FAILED VERIFICATION")
    sys.exit(1 if bad else 0)


def _unlock(path: Path) -> None:
    try:
        os.chmod(path, path.stat().st_mode | stat.S_IWUSR)
    except OSError:
        pass


def cmd_restore(args, mgr: BackupManager) -> None:
    incident = load_incident()
    snap = resolve(mgr, args.snapshot, incident)
    status = classify(snap, incident)
    target = args.target.resolve()
    print(f"Snapshot : {snap['snapshot_id']}  ({snap['created_at']})\nStatus   : {status}\nTarget   : {target}")
    if status.startswith("SUSPECT") and not args.force:
        sys.exit("Refusing to restore a SUSPECT snapshot (use --force to override).")
    if not args.yes and input("Move current files to evidence and restore from this snapshot? [y/N] ").lower() != "y":
        sys.exit("Aborted.")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stage = cfg.STATE_DIR / f"restore_{stamp}"
    stage.mkdir(parents=True)
    print("Downloading and verifying (SHA-256 + AES-GCM) ...")
    if _download_all(mgr, snap, args.only, stage):
        shutil.rmtree(stage, ignore_errors=True)
        sys.exit("Verification failed - target directory was NOT modified.")

    # Everything verified: move current (possibly encrypted) files aside as evidence.
    evidence = cfg.EVIDENCE_DIR / stamp
    target.mkdir(parents=True, exist_ok=True)
    restored = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
    for p in sorted(target.rglob("*")):
        rel = p.relative_to(target)
        if not p.is_file() or any(part.startswith(".") for part in rel.parts):
            continue
        if args.only and rel.as_posix() not in restored:
            continue                                          # partial restore: leave other files alone
        _unlock(p)
        dst = evidence / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(p), str(dst))
    for rel in restored:
        dst = target / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(stage / rel), str(dst))
    shutil.rmtree(stage, ignore_errors=True)

    if incident and target == cfg.WATCH_DIR and not args.only:
        cfg.INCIDENT_HISTORY_DIR.mkdir(parents=True, exist_ok=True)
        shutil.move(str(cfg.INCIDENT_FILE), str(cfg.INCIDENT_HISTORY_DIR / f"incident_{stamp}.json"))
        print("Incident archived - monitor.py will resume protection automatically.")
    print(f"\nRESTORED {len(restored)} verified files.  Encrypted originals kept in: {evidence}")
    print("Reminder: find and remove the attacker's foothold before going back online.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key-file", type=Path, default=cfg.KEY_FILE, help="master key (e.g. from offline media)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list", help="list snapshots")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("verify", help="download + verify without restoring")
    p.add_argument("snapshot", help="snapshot id (prefix ok) or 'latest-clean'")
    p.add_argument("--only", help="only paths containing this text")
    p = sub.add_parser("restore", help="verified rollback")
    p.add_argument("snapshot", help="snapshot id (prefix ok) or 'latest-clean'")
    p.add_argument("--target", type=Path, default=cfg.WATCH_DIR)
    p.add_argument("--only", help="partial restore: only paths containing this text")
    p.add_argument("--yes", action="store_true", help="skip confirmation")
    p.add_argument("--force", action="store_true", help="allow restoring a SUSPECT snapshot")
    args = ap.parse_args()

    cfg.ensure_dirs()
    mgr = make_manager(args.key_file)
    {"list": cmd_list, "verify": cmd_verify, "restore": cmd_restore}[args.cmd](args, mgr)


if __name__ == "__main__":
    main()
