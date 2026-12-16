#!/usr/bin/env python3
"""
monitor.py - file-integrity monitoring + ransomware detection + automatic response.

How detection works
-------------------
 * Baseline: SHA-256 + Shannon entropy of every file when we start (and after
   every verified-clean change).
 * A file is SUSPICIOUS when
     - it gets a ransomware-style extension (.locked, .encrypted ...), or
     - its content jumps to high entropy (>= ENTROPY_THRESHOLD bits/byte and
       +ENTROPY_JUMP over its known-good version), or
     - a brand-new non-compressed-format file is already high entropy.
   Naturally compressed formats (zip/jpg/mp4...) are only flagged if they used
   to be low entropy.
 * ATTACK = FILE_THRESHOLD distinct suspicious files within WINDOW_SECONDS.

What happens on an attack
-------------------------
 1. State flips to UNDER_ATTACK -> NO further backups (clean snapshots stay clean).
 2. incident.json records when the first suspicious write happened.
 3. Suspect processes (touching the watched dir) are suspended or killed.
 4. Evidence is copied to quarantine/, watched files are made read-only.
 5. Alert: console + log + optional webhook.
 Run `python recover.py list` afterwards.

Snapshots are taken periodically ONLY while clean; every file passes through
the same entropy check *as it is read for upload* (see `guard`), so a snapshot
can never swallow already-encrypted data.

Limitations (be honest in production): user-space attribution of the offending
process is best effort; use EDR / eBPF / fanotify / minifilter drivers for
kernel-level blocking. A same-user attacker can undo chmod. This tool's core
value is that the *immutable encrypted cloud copy* survives regardless.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import stat
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import config as cfg
from backup import BackupManager, CloudVault, SnapshotAborted
from crypto_utils import fingerprint, load_or_create_master_key, sha256_bytes, shannon_entropy

log = logging.getLogger("monitor")
CLEAN, UNDER_ATTACK = "CLEAN", "UNDER_ATTACK"


def is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


# =========================================================================== #
#  Process attribution (best effort, user-space)
# =========================================================================== #
def find_suspect_processes(watch_dir: Path) -> List[Tuple[psutil.Process, str]]:
    """Processes of the current user that have the protected directory open, as cwd, or in argv."""
    me = psutil.Process()
    protected = {me.pid} | {p.pid for p in me.parents()}
    try:
        my_user = me.username()
    except psutil.Error:
        my_user = None
    found: List[Tuple[psutil.Process, str]] = []

    for p in psutil.process_iter(["pid", "name", "cmdline", "cwd", "username"]):
        try:
            info = p.info
            if p.pid in protected or (my_user and info.get("username") != my_user):
                continue
            if (info.get("name") or "").lower() in cfg.PROCESS_ALLOWLIST:
                continue
            cmdline = info.get("cmdline") or []
            if any(os.path.basename(a) in ("monitor.py", "recover.py", "backup.py") for a in cmdline[1:3]):
                continue                                    # never touch our own tooling
            why = None
            cwd = Path(info["cwd"]) if info.get("cwd") else None
            for arg in cmdline[1:]:
                if arg.startswith("-"):
                    continue
                ap = Path(arg)
                if not ap.is_absolute() and cwd:
                    ap = cwd / ap
                if is_within(ap, watch_dir):
                    why = f"argument '{arg}' points into protected dir"
                    break
            if not why:
                for f in p.open_files():
                    if is_within(Path(f.path), watch_dir):
                        why = f"has {f.path} open"
                        break
            if why:
                found.append((p, why))
        except (psutil.Error, OSError):
            continue
    return found


# =========================================================================== #
#  Monitor
# =========================================================================== #
class RansomwareMonitor:
    def __init__(self, watch_dir: Path, backup: BackupManager, interval: float) -> None:
        self.watch_dir = watch_dir.resolve()
        self.backup = backup
        self.interval = interval
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.baseline: Dict[str, dict] = {}
        self.flagged: Dict[str, Tuple[float, str]] = {}      # rel -> (timestamp, reason)
        self.dirty = False
        self.last_snapshot = 0.0
        self.state = UNDER_ATTACK if cfg.INCIDENT_FILE.exists() else CLEAN
        if self.state == UNDER_ATTACK:
            log.error("Unresolved incident found (%s). Run `python recover.py restore ...` first.",
                      cfg.INCIDENT_FILE)

    # ------------------------------ baseline -------------------------------- #
    def _ignored(self, path: Path, rel: str) -> bool:
        return (any(part.startswith(".") for part in Path(rel).parts)
                or path.name.endswith("~") or path.suffix.lower() in cfg.TEMP_EXT
                or is_within(path, cfg.STATE_DIR))

    def _rel(self, path: Path) -> Optional[str]:
        try:
            return path.resolve().relative_to(self.watch_dir).as_posix()
        except ValueError:
            return None

    @staticmethod
    def _entry(sha: str, ent: float, size: int, path: Path) -> dict:
        return {"sha256": sha, "entropy": round(ent, 3), "size": size, "mtime_ns": path.stat().st_mtime_ns}

    def initial_scan(self) -> None:
        with self.lock:
            self.baseline = {}
            for p in self.watch_dir.rglob("*"):
                rel = self._rel(p)
                if rel is None or p.is_symlink() or not p.is_file() or self._ignored(p, rel):
                    continue
                try:
                    sha, ent, size = fingerprint(p)
                    self.baseline[rel] = self._entry(sha, ent, size, p)
                    if size >= cfg.MIN_BYTES and ent >= cfg.ENTROPY_THRESHOLD and p.suffix.lower() not in cfg.COMPRESSED_EXT:
                        log.warning("Baseline file %s already has high entropy (%.2f) - is it clean?", rel, ent)
                except OSError:
                    continue
            self._save_baseline()
            log.info("Baseline built: %d files", len(self.baseline))

    def _save_baseline(self) -> None:
        tmp = cfg.BASELINE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.baseline, indent=1))
        tmp.replace(cfg.BASELINE_FILE)

    # ------------------------------ detection ------------------------------- #
    @staticmethod
    def _assess(ext: str, size: int, ent: float, sha: str, prev: Optional[dict]) -> Optional[str]:
        """Return a human-readable reason if this file version looks ransomware-damaged."""
        if ext in cfg.RANSOM_EXT:
            return f"ransomware-style extension '{ext}'"
        if prev and prev["sha256"] == sha:
            return None                                       # unchanged
        if size < cfg.MIN_BYTES or ent < cfg.ENTROPY_THRESHOLD:
            return None                                       # too small / looks like normal data
        if ext in cfg.COMPRESSED_EXT and (prev is None or (prev.get("entropy") or 0) >= cfg.ENTROPY_THRESHOLD):
            return None                                       # naturally high entropy
        if prev is None:
            return f"new high-entropy file ({ent:.2f} bits/byte)"
        if ent - (prev.get("entropy") or 0) >= cfg.ENTROPY_JUMP:
            return f"entropy jump {prev['entropy']:.2f} -> {ent:.2f} bits/byte"
        return None

    def handle(self, src: str, prev_override: Optional[dict] = None) -> None:
        """Called by the watchdog thread for created / modified / moved files."""
        path = Path(src)
        rel = self._rel(path)
        if rel is None or self._ignored(path, rel):
            return
        with self.lock:
            if self.state != CLEAN:
                return
            try:
                sha, ent, size = fingerprint(path)
                entry = self._entry(sha, ent, size, path)
            except (OSError, ValueError):
                return                                        # vanished / locked / directory
            prev = self.baseline.get(rel) or prev_override
            reason = self._assess(path.suffix.lower(), size, ent, sha, prev)
            if reason:
                self._flag(rel, reason)
            elif not prev or prev["sha256"] != sha:
                self.baseline[rel] = entry                    # legitimate change -> new known-good
                self.dirty = True
            else:
                self.baseline[rel] = entry

    def handle_move(self, src: str, dest: str) -> None:
        old_rel = self._rel(Path(src))
        with self.lock:
            old = self.baseline.pop(old_rel, None) if old_rel else None
        self.handle(dest, prev_override=old)

    def _prune_flagged(self) -> None:
        cutoff = time.time() - cfg.WINDOW_SECONDS
        for rel in [r for r, (ts, _) in self.flagged.items() if ts < cutoff]:
            del self.flagged[rel]

    def _flag(self, rel: str, reason: str) -> None:
        with self.lock:
            self.flagged[rel] = (time.time(), reason)
            self._prune_flagged()
            log.warning("SUSPICIOUS [%d/%d]: %s - %s", len(self.flagged), cfg.FILE_THRESHOLD, rel, reason)
            if len(self.flagged) >= cfg.FILE_THRESHOLD and self.state == CLEAN:
                self._respond()

    # ------------------------------ response -------------------------------- #
    def _respond(self) -> None:
        self.state = UNDER_ATTACK                             # 1. stop all backups immediately
        flagged = dict(self.flagged)
        first = min(ts for ts, _ in flagged.values())
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        procs = self._contain_processes()                     # 3. freeze the attacker
        copied = self._quarantine(flagged, stamp)             # 4. preserve evidence ...
        locked = self._lockdown() if cfg.LOCKDOWN else 0      #    ... then make files read-only

        last_clean = None
        try:
            last_clean = json.loads(cfg.SNAPSHOT_LOG.read_text())[-1]["id"]
        except (OSError, ValueError, IndexError):
            pass
        incident = {
            "detected_at": utcnow(),
            "first_suspicious_at": datetime.fromtimestamp(first, timezone.utc).isoformat(),
            "suspicious_files": {r: why for r, (_, why) in flagged.items()},
            "last_clean_snapshot": last_clean,
            "processes": procs, "quarantined_files": copied, "files_locked_read_only": locked,
        }
        cfg.INCIDENT_FILE.write_text(json.dumps(incident, indent=2))   # 2. recover.py reads this
        self._alert(incident)                                          # 5. tell a human

    def _contain_processes(self) -> List[dict]:
        results = []
        for p, why in find_suspect_processes(self.watch_dir):
            rec = {"pid": p.pid, "name": p.name(), "why": why, "action": "alert-only"}
            try:
                if cfg.RESPONSE_ACTION == "suspend":
                    p.suspend()
                    rec["action"] = "SUSPENDED (inspect, then `kill -9 PID`; resume with `kill -CONT PID`)"
                elif cfg.RESPONSE_ACTION == "kill":
                    p.kill()
                    rec["action"] = "KILLED"
            except psutil.Error as exc:
                rec["action"] = f"failed: {exc}"
            results.append(rec)
        return results

    def _quarantine(self, flagged: Dict[str, Tuple[float, str]], stamp: str) -> int:
        dest_root = cfg.QUARANTINE_DIR / stamp
        n = 0
        for rel in flagged:
            src = self.watch_dir / rel
            try:
                if src.is_file() and src.stat().st_size < 50 * 1024 * 1024:
                    dst = dest_root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    n += 1
            except OSError:
                continue
        return n

    def _lockdown(self) -> int:
        n = 0
        for p in self.watch_dir.rglob("*"):
            try:
                if p.is_file() and not p.is_symlink():
                    os.chmod(p, p.stat().st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
                    n += 1
            except OSError:
                continue
        return n

    def _alert(self, incident: dict) -> None:
        msg = (f"RANSOMWARE ACTIVITY DETECTED in {self.watch_dir}\n"
               f"  first suspicious write : {incident['first_suspicious_at']}\n"
               f"  suspicious files       : {len(incident['suspicious_files'])}\n"
               f"  processes              : {incident['processes'] or 'none identified'}\n"
               f"  last clean snapshot    : {incident['last_clean_snapshot']}\n"
               f"  -> backups PAUSED, files locked read-only, evidence in {cfg.QUARANTINE_DIR}\n"
               f"  -> recover with: python recover.py list && python recover.py restore latest-clean")
        log.critical("\n%s\n%s\n%s", "!" * 78, msg, "!" * 78)
        url = cfg.ALERT_WEBHOOK_URL
        if url.startswith(("https://", "http://")):           # refuse file:// etc.
            try:
                req = urllib.request.Request(url, data=json.dumps({"text": msg}).encode(),
                                             headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=5).close()
            except Exception as exc:  # noqa: BLE001 - alerting must never crash the monitor
                log.error("Webhook failed: %s", exc)

    # ------------------------------ snapshots ------------------------------- #
    def guard(self, rel: str, path: Path, data: bytes) -> None:
        """Entropy gate applied to each file *as it is read for upload*."""
        sha = sha256_bytes(data)
        ent = shannon_entropy(data[: cfg.SAMPLE_BYTES])
        with self.lock:
            if self.state != CLEAN:
                raise SnapshotAborted("attack in progress")
            prev = self.baseline.get(rel)
            reason = self._assess(path.suffix.lower(), len(data), ent, sha, prev)
            if reason:
                self._flag(rel, reason)
                raise SnapshotAborted(f"{rel}: {reason}")
            self.baseline[rel] = self._entry(sha, ent, len(data), path)

    def try_snapshot(self, label: str = "auto") -> None:
        with self.lock:
            self._prune_flagged()
            if self.state != CLEAN or self.flagged:
                return                                         # never snapshot while suspicious
        try:
            snap = self.backup.take_snapshot(self.watch_dir, label, guard=self.guard)
        except SnapshotAborted as exc:
            log.warning("Snapshot aborted, nothing recorded: %s", exc)
            return
        except Exception:  # noqa: BLE001 - e.g. cloud unreachable; retry next interval
            log.exception("Snapshot failed")
            return
        with self.lock:
            if self.state != CLEAN:
                return
            try:
                history = json.loads(cfg.SNAPSHOT_LOG.read_text())
            except (OSError, ValueError):
                history = []
            history.append({"id": snap["snapshot_id"], "created_at": snap["created_at"],
                            "file_count": snap["file_count"]})
            cfg.SNAPSHOT_LOG.write_text(json.dumps(history, indent=1))
            self._save_baseline()
            self.dirty = False
            self.last_snapshot = time.time()

    def _backup_loop(self) -> None:
        while not self.stop_event.wait(1.0):
            with self.lock:
                if self.state == UNDER_ATTACK and not cfg.INCIDENT_FILE.exists():
                    log.info("Incident cleared by recover.py - resuming normal monitoring")
                    self.initial_scan()                        # re-baseline the restored data
                    self.flagged.clear()
                    self.state, self.dirty = CLEAN, True
                due = (self.state == CLEAN and self.dirty
                       and time.time() - self.last_snapshot >= self.interval)
            if due:
                self.try_snapshot()

    # ------------------------------ lifecycle ------------------------------- #
    def run(self) -> None:
        if self.state == CLEAN:
            self.initial_scan()
            self.try_snapshot("initial")
        observer = Observer()
        observer.schedule(_Handler(self), str(self.watch_dir), recursive=True)
        observer.start()
        threading.Thread(target=self._backup_loop, daemon=True).start()
        log.info("Monitoring %s (window=%ss, threshold=%d files, action=%s). Ctrl+C to stop.",
                 self.watch_dir, cfg.WINDOW_SECONDS, cfg.FILE_THRESHOLD, cfg.RESPONSE_ACTION)
        try:
            while observer.is_alive():
                observer.join(1)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_event.set()
            observer.stop()
            observer.join()
            if self.state == CLEAN:
                self._save_baseline()


class _Handler(FileSystemEventHandler):
    """Forwards file events (not directory events) to the monitor."""

    def __init__(self, mon: RansomwareMonitor) -> None:
        self.mon = mon

    def on_created(self, event):
        if not event.is_directory:
            self.mon.handle(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.mon.handle(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.mon.handle_move(event.src_path, event.dest_path)


def main() -> None:
    ap = argparse.ArgumentParser(description="Ransomware detection + immutable cloud backup daemon")
    ap.add_argument("--watch", type=Path, default=cfg.WATCH_DIR, help="directory to protect")
    ap.add_argument("--interval", type=float, default=cfg.BACKUP_INTERVAL, help="seconds between auto snapshots")
    args = ap.parse_args()

    cfg.ensure_dirs()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-8s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler(cfg.LOG_FILE)])
    args.watch.mkdir(parents=True, exist_ok=True)

    vault = CloudVault()
    try:
        vault.ensure_bucket()
    except Exception as exc:  # noqa: BLE001
        log.error("Cloud storage unreachable (%s). Detection still works; backups will retry.", exc)
    manager = BackupManager(vault, load_or_create_master_key(cfg.KEY_FILE))
    RansomwareMonitor(args.watch, manager, args.interval).run()


if __name__ == "__main__":
    main()
