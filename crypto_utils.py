"""
crypto_utils.py - shared helpers: AES-256-GCM, key handling, SHA-256, Shannon entropy.

Design notes
------------
* Zero-trust: data is encrypted LOCALLY; the cloud only ever sees ciphertext.
* AES-256-GCM is authenticated encryption: any tampering with a backup makes
  decryption fail (InvalidTag), in addition to our explicit SHA-256 checks.
* One 32-byte master key is split with HKDF into an encryption key and a MAC
  key (the latter is used to derive opaque blob names so the cloud learns
  nothing about file contents/hashes).
* Blob layout: nonce(12) || ciphertext || tag(16).  A fresh random nonce is
  generated per encryption (never reuse a nonce with the same key).
"""
from __future__ import annotations

import hashlib
import logging
import math
import os
from collections import Counter
from pathlib import Path
from typing import Tuple

from cryptography.exceptions import InvalidTag  # re-exported for callers
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import config as cfg

log = logging.getLogger("crypto")
NONCE_SIZE = 12
__all__ = [
    "InvalidTag", "load_or_create_master_key", "load_master_key", "derive_keys",
    "encrypt_bytes", "decrypt_bytes", "sha256_bytes", "sha256_file",
    "shannon_entropy", "fingerprint",
]


# ------------------------------- keys ------------------------------------- #
def load_or_create_master_key(path: Path) -> bytes:
    """Used by the backup side. Creates a new random 256-bit key on first run."""
    path = Path(path)
    if path.exists():
        return load_master_key(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # owner-only
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    log.warning("Generated NEW master key at %s - copy it to OFFLINE storage NOW. "
                "Without it your backups cannot be decrypted.", path)
    return key


def load_master_key(path: Path) -> bytes:
    """Used by the recovery side. NEVER creates a key (a fresh key could not decrypt anything)."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Master key not found: {path} (restore it from your offline copy)")
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError("Master key must be exactly 32 bytes")
    return key


def derive_keys(master: bytes) -> Tuple[bytes, bytes]:
    """Split the master key into (encryption_key, mac_key) using HKDF-SHA256."""
    def _derive(info: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(master)
    return _derive(b"rrds/enc/v1"), _derive(b"rrds/mac/v1")


# ---------------------------- AES-256-GCM --------------------------------- #
def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return nonce || ciphertext||tag. `aad` binds the ciphertext to its identity."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_bytes(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Raises InvalidTag if the blob was modified or the key/AAD is wrong."""
    if len(blob) < NONCE_SIZE + 16:
        raise InvalidTag()
    return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], aad)


# ------------------------- hashing & entropy ------------------------------ #
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Bits per byte (0..8). Text ~4-5, compressed ~7.9, encrypted/random ~7.99."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def fingerprint(path: Path, sample_size: int = cfg.SAMPLE_BYTES) -> Tuple[str, float, int]:
    """One pass over a file -> (sha256, entropy of first `sample_size` bytes, size)."""
    h = hashlib.sha256()
    sample = bytearray()
    size = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            if len(sample) < sample_size:
                sample += chunk[: sample_size - len(sample)]
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), shannon_entropy(bytes(sample)), size
