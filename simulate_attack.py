#!/usr/bin/env python3
"""
simulate_attack.py - SAFE ransomware *behaviour* simulator for demos/tests.

It reproduces only the observable symptoms the monitor looks for (files replaced
by high-entropy bytes, some renamed with a ransom-style extension). It has no
networking, persistence, spreading, key management or ransom note.

Safety interlocks (all enforced in code):
  * target must be INSIDE this project folder,
  * target must contain the marker file created by `setup`,
  * at most 200 files, each <= 5 MB.
It only ever touches the disposable demo files that `setup` generated.

    python simulate_attack.py setup  --target demo_data    # create sandbox with sample files
    python simulate_attack.py attack --target demo_data    # simulate the attack
"""
from __future__ import annotations

import argparse
import os
import random
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MARKER = ".SIMULATION_SANDBOX"
MARKER_TEXT = "RRDS-SIMULATION-SANDBOX: files here are disposable demo data\n"
WORDS = ("quarterly revenue invoice customer contract meeting budget forecast project "
         "milestone report archive payroll supplier schedule review audit policy backup").split()


def check_sandbox(target: Path) -> Path:
    target = target.resolve()
    try:
        target.relative_to(BASE_DIR)
    except ValueError:
        sys.exit(f"REFUSED: {target} is outside the project folder {BASE_DIR}")
    return target


def setup(target: Path) -> None:
    target = check_sandbox(target)
    target.mkdir(parents=True, exist_ok=True)
    marker = target / MARKER
    if any(p for p in target.iterdir() if p.name != MARKER) and not marker.exists():
        sys.exit("REFUSED: directory is not empty and is not a simulation sandbox.")
    for p in sorted(target.rglob("*"), reverse=True):          # reset previous demo content
        if p.is_file() and p.name != MARKER:
            os.chmod(p, 0o644)
            p.unlink()
        elif p.is_dir():
            try:
                p.rmdir()
            except OSError:
                pass
    marker.write_text(MARKER_TEXT)

    rng = random.Random(42)
    layout = {"docs": ("txt", 10), "finance": ("csv", 8), "notes": ("md", 7)}
    for folder, (ext, count) in layout.items():
        (target / folder).mkdir(exist_ok=True)
        for i in range(1, count + 1):
            if ext == "csv":
                body = "id,customer,amount,status\n" + "\n".join(
                    f"{n},{rng.choice(WORDS)}-{rng.randint(100, 999)},{rng.randint(10, 9999)}.{rng.randint(0, 99):02d},"
                    f"{rng.choice(['paid', 'open', 'overdue'])}" for n in range(250))
            else:
                body = "\n".join(" ".join(rng.choices(WORDS, k=12)) + "." for _ in range(80))
            (target / folder / f"{folder}_{i:02d}.{ext}").write_text(body)
    print(f"Sandbox ready: {sum(1 for _ in target.rglob('*') if _.is_file()) - 1} demo files in {target}")


def attack(target: Path, delay: float) -> None:
    target = check_sandbox(target)
    if not (target / MARKER).exists():
        sys.exit("REFUSED: no simulation marker. Run `setup` first.")
    files = [p for p in sorted(target.rglob("*"))
             if p.is_file() and not p.name.startswith(".")]
    if len(files) > 200 or any(p.stat().st_size > 5 * 1024 * 1024 for p in files):
        sys.exit("REFUSED: too many/too large files for a safe simulation.")

    print(f"[sim] PID {os.getpid()} 'encrypting' {len(files)} demo files (delay {delay}s) ...")
    for i, p in enumerate(files):
        try:
            p.write_bytes(os.urandom(p.stat().st_size))        # high-entropy overwrite
            if i % 2 == 0:                                     # half get a ransom-style extension
                p.rename(p.with_name(p.name + ".locked"))
            print(f"[sim] encrypted {p.relative_to(target)}")
        except PermissionError:
            print(f"[sim] write BLOCKED (file is read-only) -> {p.relative_to(target)}")
        except OSError as exc:
            print(f"[sim] error on {p.name}: {exc}")
        time.sleep(delay)
    print("[sim] finished. Run: python recover.py list")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("setup", "attack"):
        p = sub.add_parser(name)
        p.add_argument("--target", type=Path, required=True)
        if name == "attack":
            p.add_argument("--delay", type=float, default=0.4, help="seconds between files")
    args = ap.parse_args()
    setup(args.target) if args.cmd == "setup" else attack(args.target, args.delay)


if __name__ == "__main__":
    main()
