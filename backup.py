
#!/usr/bin/env python3
"""
backup.py - Local encrypted and versioned backup storage.

No AWS, MinIO, Docker, or cloud account required.

Backups are encrypted with AES-256-GCM and stored locally.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import os
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

import config as cfg

from crypto_utils import (
    InvalidTag,
    decrypt_bytes,
    derive_keys,
    encrypt_bytes,
    load_or_create_master_key,
    sha256_bytes,
)

log = logging.getLogger("backup")

# Separate local backup directory.
BACKUP_ROOT = Path(
    os.environ.get(
        "RECOVERX_BACKUP_DIR",
        r"C:\RECOVERX_BACKUPS"
    )
).expanduser().resolve()

Guard = Callable[[str, Path, bytes], None]


class SnapshotAborted(Exception):
    """Snapshot stopped by the safety guard."""


class IntegrityError(Exception):
    """Checksum mismatch or authentication failure."""


# ===================================================================== #
# Local storage
# ===================================================================== #

class LocalVault:

    def __init__(self) -> None:
        self.root = BACKUP_ROOT
        self.objects_dir = self.root / "objects"
        self.index_file = self.root / "vault_index.json"

        self.ensure_bucket()

    def ensure_bucket(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.objects_dir.mkdir(parents=True, exist_ok=True)

        watch_dir = cfg.WATCH_DIR.resolve()

        # Backups must not be stored inside the watched directory.
        if self.root == watch_dir or watch_dir in self.root.parents:
            raise ValueError(
                "Backup directory must be outside WATCH_DIR."
            )

    def _load_metadata(self) -> dict:
        try:
            return json.loads(
                self.index_file.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            return {}

    def _save_metadata(self, data: dict) -> None:
        temp = self.index_file.with_suffix(".tmp")

        temp.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8"
        )

        temp.replace(self.index_file)

    @staticmethod
    def _key_id(key: str) -> str:
        return hashlib.sha256(
            key.encode("utf-8")
        ).hexdigest()

    def put_locked(
        self,
        key: str,
        body: bytes,
        metadata: Optional[Dict[str, str]] = None
    ) -> str:
        """
        Save a new version without overwriting previous versions.

        This is local versioning, not hardware-enforced immutability.
        """

        data = self._load_metadata()

        key_id = self._key_id(key)

        object_dir = self.objects_dir / key_id
        object_dir.mkdir(parents=True, exist_ok=True)

        version_id = uuid.uuid4().hex

        filename = version_id + ".enc"
        destination = object_dir / filename
        temporary = object_dir / (filename + ".tmp")

        temporary.write_bytes(body)
        temporary.replace(destination)

        record = {
            "Key": key,
            "VersionId": version_id,
            "LastModified": datetime.now(
                timezone.utc
            ).isoformat(),
            "filename": filename,
            "metadata": metadata or {},
        }

        data.setdefault(key, []).append(record)

        try:
            self._save_metadata(data)
        except Exception:
            destination.unlink(missing_ok=True)
            raise

        return version_id

    def get(
        self,
        key: str,
        version_id: Optional[str] = None
    ) -> bytes:

        data = self._load_metadata()
        versions = data.get(key, [])

        if not versions:
            raise FileNotFoundError(
                f"No backup object found: {key}"
            )

        if version_id and version_id != "null":
            selected = next(
                (
                    item for item in versions
                    if item["VersionId"] == version_id
                ),
                None
            )

            if selected is None:
                raise FileNotFoundError(
                    f"Backup version not found: {version_id}"
                )
        else:
            selected = max(
                versions,
                key=lambda item: item["LastModified"]
            )

        object_path = (
            self.objects_dir
            / self._key_id(key)
            / selected["filename"]
        )

        return object_path.read_bytes()

    def list_versions(self, prefix: str) -> List[dict]:

        data = self._load_metadata()
        output = []

        for key, versions in data.items():

            if not key.startswith(prefix):
                continue

            for item in versions:
                output.append({
                    "Key": key,
                    "VersionId": item["VersionId"],
                    "LastModified": datetime.fromisoformat(
                        item["LastModified"]
                    ),
                })

        return output


# Preserve the class name used by existing project files.
CloudVault = LocalVault


# ===================================================================== #
# Backup manager
# ===================================================================== #

class BackupManager:

    def __init__(
        self,
        vault: CloudVault,
        master_key: bytes
    ) -> None:

        self.vault = vault
        self.enc_key, self.mac_key = derive_keys(master_key)

        self.index: Dict[str, dict] = self._load_index()

    def _blob_id(self, plain_sha256: str) -> str:

        return hmac.new(
            self.mac_key,
            plain_sha256.encode(),
            hashlib.sha256
        ).hexdigest()

    def _load_index(self) -> Dict[str, dict]:

        try:
            return json.loads(
                cfg.BLOB_INDEX_FILE.read_text(
                    encoding="utf-8"
                )
            )
        except (OSError, ValueError):
            return {}

    def _save_index(self) -> None:

        cfg.BLOB_INDEX_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temp = cfg.BLOB_INDEX_FILE.with_suffix(".tmp")

        temp.write_text(
            json.dumps(self.index, indent=2),
            encoding="utf-8"
        )

        temp.replace(cfg.BLOB_INDEX_FILE)

    @staticmethod
    def iter_files(root: Path):

        for path in sorted(root.rglob("*")):

            relative = path.relative_to(root)

            if (
                path.is_symlink()
                or not path.is_file()
                or any(part.startswith(".") for part in relative.parts)
            ):
                continue

            yield path, relative.as_posix()

    # ----------------------------------------------------------------- #
    # Snapshot
    # ----------------------------------------------------------------- #

    def take_snapshot(
        self,
        watch_dir: Path,
        label: str = "manual",
        guard: Optional[Guard] = None
    ) -> dict:

        watch_dir = watch_dir.resolve()

        if not watch_dir.is_dir():
            raise FileNotFoundError(
                f"Watch directory does not exist: {watch_dir}"
            )

        now = datetime.now(timezone.utc)

        snapshot_id = (
            now.strftime("%Y%m%dT%H%M%S%f") + "Z"
        )

        files: Dict[str, dict] = {}

        uploaded = 0
        reused = 0

        for path, relative in self.iter_files(watch_dir):

            try:
                if path.stat().st_size > cfg.MAX_FILE_BYTES:
                    log.warning(
                        "Skipping oversized file: %s",
                        relative
                    )
                    continue

                data = path.read_bytes()

            except (FileNotFoundError, PermissionError) as exc:
                log.warning(
                    "Skipping %s: %s",
                    relative,
                    exc
                )
                continue

            if guard:
                guard(relative, path, data)

            plain_sha = sha256_bytes(data)
            blob_id = self._blob_id(plain_sha)

            known = self.index.get(blob_id)

            if known:

                version_id = known["version_id"]
                cipher_sha = known["cipher_sha256"]

                reused += 1

            else:

                ciphertext = encrypt_bytes(
                    self.enc_key,
                    data,
                    aad=blob_id.encode()
                )

                cipher_sha = sha256_bytes(ciphertext)

                version_id = self.vault.put_locked(
                    f"blobs/{blob_id}.enc",
                    ciphertext,
                    {"cipher-sha256": cipher_sha}
                )

                self.index[blob_id] = {
                    "version_id": version_id,
                    "cipher_sha256": cipher_sha
                }

                uploaded += 1

            files[relative] = {
                "blob": blob_id,
                "version_id": version_id,
                "sha256": plain_sha,
                "cipher_sha256": cipher_sha,
                "size": len(data),
                "mtime": path.stat().st_mtime,
            }

        manifest = {
            "snapshot_id": snapshot_id,
            "created_at": now.isoformat(),
            "label": label,
            "file_count": len(files),
            "files": files,
        }

        payload = json.dumps(
            manifest,
            sort_keys=True
        ).encode()

        sealed = encrypt_bytes(
            self.enc_key,
            payload,
            aad=f"manifest:{snapshot_id}".encode()
        )

        self.vault.put_locked(
            f"snapshots/{snapshot_id}.enc",
            sealed
        )

        self._save_index()

        log.info(
            "Snapshot %s: %d files (%d stored, %d reused)",
            snapshot_id,
            len(files),
            uploaded,
            reused
        )

        return manifest

    # ----------------------------------------------------------------- #
    # Reading and recovery
    # ----------------------------------------------------------------- #

    def load_manifest(self, key: str) -> Optional[dict]:

        snapshot_id = key.rsplit("/", 1)[-1][:-4]

        versions = sorted(
            self.vault.list_versions(key),
            key=lambda item: item["LastModified"],
            reverse=True
        )

        bad = 0

        for version in versions:

            if version["Key"] != key:
                continue

            try:

                raw = decrypt_bytes(
                    self.enc_key,
                    self.vault.get(
                        key,
                        version["VersionId"]
                    ),
                    aad=f"manifest:{snapshot_id}".encode()
                )

                manifest = json.loads(raw)

                manifest["_tampered_versions"] = bad

                return manifest

            except (InvalidTag, ValueError):
                bad += 1

        return None

    def list_snapshots(self) -> List[dict]:

        keys = {
            item["Key"]
            for item in self.vault.list_versions("snapshots/")
        }

        output = [
            manifest
            for manifest in (
                self.load_manifest(key)
                for key in keys
            )
            if manifest
        ]

        return sorted(
            output,
            key=lambda item: item["created_at"]
        )

    def fetch_and_verify(self, entry: dict) -> bytes:

        blob_id = entry["blob"]

        ciphertext = self.vault.get(
            f"blobs/{blob_id}.enc",
            entry["version_id"]
        )

        if sha256_bytes(ciphertext) != entry["cipher_sha256"]:
            raise IntegrityError(
                "Ciphertext SHA-256 mismatch"
            )

        try:
            plaintext = decrypt_bytes(
                self.enc_key,
                ciphertext,
                aad=blob_id.encode()
            )

        except InvalidTag as exc:
            raise IntegrityError(
                "AES-GCM authentication failed"
            ) from exc

        if sha256_bytes(plaintext) != entry["sha256"]:
            raise IntegrityError(
                "Plaintext SHA-256 mismatch"
            )

        return plaintext


# ===================================================================== #
# Command-line interface
# ===================================================================== #

def main() -> None:

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s"
    )

    parser = argparse.ArgumentParser(
        description="RECOVER.X local backup manager"
    )

    subparsers = parser.add_subparsers(
        dest="cmd",
        required=True
    )

    subparsers.add_parser(
        "init",
        help="Initialize local backup storage"
    )

    snapshot_parser = subparsers.add_parser(
        "snapshot",
        help="Create an encrypted local snapshot"
    )

    snapshot_parser.add_argument(
        "--watch",
        type=Path,
        default=cfg.WATCH_DIR
    )

    args = parser.parse_args()

    cfg.ensure_dirs()

    vault = LocalVault()

    if args.cmd == "init":

        log.info(
            "Local backup storage initialized at %s",
            BACKUP_ROOT
        )

        return

    if args.cmd == "snapshot":

        master_key = load_or_create_master_key(
            cfg.KEY_FILE
        )

        manager = BackupManager(
            vault,
            master_key
        )

        manager.take_snapshot(
            args.watch.resolve(),
            label="manual"
        )


if __name__ == "__main__":
    main()
