"""
Local file-system provider — stores key material in an encrypted SQLite vault.

Suitable for development, single-node deployments, and air-gapped environments.
Production deployments should layer an HSM or cloud KMS provider on top.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from keyhaven.core.exceptions import ProviderError
from keyhaven.core.models import (
    KeyAlgorithm,
    KeyMaterial,
    KeyMetadata,
    KeyState,
)
from keyhaven.providers.base import BaseProvider

logger = logging.getLogger(__name__)

_SYMMETRIC_ALGOS = {
    KeyAlgorithm.AES_256_GCM,
    KeyAlgorithm.AES_128_GCM,
    KeyAlgorithm.CHACHA20_POLY1305,
}

_NONCE_SIZE = 12  # 96-bit nonce for GCM and ChaCha20


class LocalProvider(BaseProvider):
    """
    SQLite-backed local key store with envelope encryption.

    Parameters
    ----------
    vault_path : str | Path
        Path to the SQLite database file.
    master_passphrase : str | None
        Passphrase used to derive the master wrapping key via PBKDF2.
        If None, reads from the KEYHAVEN_MASTER_PASSPHRASE env-var.
    """

    def __init__(
        self,
        vault_path: str | Path = "keyhaven.vault.db",
        master_passphrase: Optional[str] = None,
    ) -> None:
        self._vault_path = Path(vault_path)
        passphrase = master_passphrase or os.environ.get("KEYHAVEN_MASTER_PASSPHRASE", "")
        if not passphrase:
            raise ProviderError("local", "Master passphrase is required (set KEYHAVEN_MASTER_PASSPHRASE)")
        self._master_key = self._derive_master_key(passphrase)
        self._init_db()

    @property
    def name(self) -> str:
        return "local"

    # -- master key derivation -----------------------------------------

    @staticmethod
    def _derive_master_key(passphrase: str, salt: bytes = b"keyhaven-v1-salt") -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600_000,
        )
        return kdf.derive(passphrase.encode())

    # -- database init -------------------------------------------------

    def _init_db(self) -> None:
        conn = self._connect()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS keys (
                key_id      TEXT PRIMARY KEY,
                metadata    TEXT NOT NULL,
                wrapped_key BLOB,
                private_key BLOB,
                public_key  BLOB,
                destroyed   INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_alias ON keys(json_extract(metadata, '$.alias'));
            """
        )
        conn.close()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self._vault_path))

    # -- envelope wrap / unwrap ----------------------------------------

    def _wrap(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(_NONCE_SIZE)
        cipher = AESGCM(self._master_key)
        ct = cipher.encrypt(nonce, plaintext, None)
        return nonce + ct

    def _unwrap(self, blob: bytes) -> bytes:
        nonce, ct = blob[:_NONCE_SIZE], blob[_NONCE_SIZE:]
        cipher = AESGCM(self._master_key)
        return cipher.decrypt(nonce, ct, None)

    # -- key generation ------------------------------------------------

    def generate(self, metadata: KeyMetadata) -> KeyMaterial:
        algo = metadata.algorithm

        if algo in _SYMMETRIC_ALGOS:
            raw = os.urandom(algo.key_size_bits // 8)
            material = KeyMaterial(metadata=metadata, key_bytes=raw)
        elif algo in (KeyAlgorithm.RSA_2048, KeyAlgorithm.RSA_4096):
            material = self._generate_rsa(metadata)
        elif algo in (KeyAlgorithm.EC_P256, KeyAlgorithm.EC_P384):
            material = self._generate_ec(metadata)
        else:
            raise ProviderError("local", f"Unsupported algorithm: {algo.value}")

        self._persist(material)
        return material

    def _generate_rsa(self, metadata: KeyMetadata) -> KeyMaterial:
        key_size = metadata.algorithm.key_size_bits
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return KeyMaterial(
            metadata=metadata,
            key_bytes=priv_pem,
            private_bytes=priv_pem,
            public_bytes=pub_pem,
        )

    def _generate_ec(self, metadata: KeyMetadata) -> KeyMaterial:
        curve_map = {
            KeyAlgorithm.EC_P256: ec.SECP256R1(),
            KeyAlgorithm.EC_P384: ec.SECP384R1(),
        }
        private_key = ec.generate_private_key(curve_map[metadata.algorithm])
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return KeyMaterial(
            metadata=metadata,
            key_bytes=priv_pem,
            private_bytes=priv_pem,
            public_bytes=pub_pem,
        )

    def _persist(self, material: KeyMaterial) -> None:
        meta_json = json.dumps(material.metadata.to_dict())
        wrapped = self._wrap(material.key_bytes)
        wrapped_priv = self._wrap(material.private_bytes) if material.private_bytes else None
        pub = material.public_bytes

        conn = self._connect()
        conn.execute(
            "INSERT OR REPLACE INTO keys (key_id, metadata, wrapped_key, private_key, public_key) "
            "VALUES (?, ?, ?, ?, ?)",
            (material.metadata.key_id, meta_json, wrapped, wrapped_priv, pub),
        )
        conn.commit()
        conn.close()

    # -- retrieval -----------------------------------------------------

    def get(self, key_id: str) -> Optional[KeyMaterial]:
        conn = self._connect()
        row = conn.execute(
            "SELECT metadata, wrapped_key, private_key, public_key, destroyed FROM keys WHERE key_id = ?",
            (key_id,),
        ).fetchone()
        conn.close()
        if row is None or row[4]:
            return None

        meta = self._row_to_metadata(row[0])
        key_bytes = self._unwrap(row[1])
        priv_bytes = self._unwrap(row[2]) if row[2] else None
        pub_bytes = row[3]
        return KeyMaterial(
            metadata=meta, key_bytes=key_bytes,
            private_bytes=priv_bytes, public_bytes=pub_bytes,
        )

    def get_metadata(self, key_id: str) -> Optional[KeyMetadata]:
        conn = self._connect()
        row = conn.execute(
            "SELECT metadata FROM keys WHERE key_id = ?", (key_id,)
        ).fetchone()
        conn.close()
        if row is None:
            return None
        return self._row_to_metadata(row[0])

    def list_keys(self) -> list[KeyMetadata]:
        conn = self._connect()
        rows = conn.execute("SELECT metadata FROM keys WHERE destroyed = 0").fetchall()
        conn.close()
        return [self._row_to_metadata(r[0]) for r in rows]

    def resolve_alias(self, alias: str) -> Optional[KeyMetadata]:
        conn = self._connect()
        row = conn.execute(
            "SELECT metadata FROM keys WHERE json_extract(metadata, '$.alias') = ? AND destroyed = 0",
            (alias,),
        ).fetchone()
        conn.close()
        if row is None:
            return None
        return self._row_to_metadata(row[0])

    # -- mutations -----------------------------------------------------

    def update_metadata(self, metadata: KeyMetadata) -> None:
        meta_json = json.dumps(metadata.to_dict())
        conn = self._connect()
        conn.execute(
            "UPDATE keys SET metadata = ? WHERE key_id = ?",
            (meta_json, metadata.key_id),
        )
        conn.commit()
        conn.close()

    def destroy_material(self, key_id: str) -> None:
        conn = self._connect()
        conn.execute(
            "UPDATE keys SET wrapped_key = NULL, private_key = NULL, destroyed = 1 WHERE key_id = ?",
            (key_id,),
        )
        conn.commit()
        conn.close()
        logger.info("Destroyed key material for %s", key_id[:12])

    # -- crypto operations ---------------------------------------------

    def encrypt(self, material: KeyMaterial, plaintext: bytes) -> bytes:
        algo = material.metadata.algorithm
        if algo == KeyAlgorithm.AES_256_GCM or algo == KeyAlgorithm.AES_128_GCM:
            nonce = os.urandom(_NONCE_SIZE)
            cipher = AESGCM(material.key_bytes)
            return nonce + cipher.encrypt(nonce, plaintext, None)
        elif algo == KeyAlgorithm.CHACHA20_POLY1305:
            nonce = os.urandom(_NONCE_SIZE)
            cipher = ChaCha20Poly1305(material.key_bytes)
            return nonce + cipher.encrypt(nonce, plaintext, None)
        elif algo in (KeyAlgorithm.RSA_2048, KeyAlgorithm.RSA_4096):
            pub_key = serialization.load_pem_public_key(material.public_bytes)
            return pub_key.encrypt(
                plaintext,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        raise ProviderError("local", f"Encryption not supported for {algo.value}")

    def decrypt(self, material: KeyMaterial, ciphertext: bytes) -> bytes:
        algo = material.metadata.algorithm
        if algo == KeyAlgorithm.AES_256_GCM or algo == KeyAlgorithm.AES_128_GCM:
            nonce, ct = ciphertext[:_NONCE_SIZE], ciphertext[_NONCE_SIZE:]
            cipher = AESGCM(material.key_bytes)
            return cipher.decrypt(nonce, ct, None)
        elif algo == KeyAlgorithm.CHACHA20_POLY1305:
            nonce, ct = ciphertext[:_NONCE_SIZE], ciphertext[_NONCE_SIZE:]
            cipher = ChaCha20Poly1305(material.key_bytes)
            return cipher.decrypt(nonce, ct, None)
        elif algo in (KeyAlgorithm.RSA_2048, KeyAlgorithm.RSA_4096):
            priv_key = serialization.load_pem_private_key(material.private_bytes, password=None)
            return priv_key.decrypt(
                ciphertext,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        raise ProviderError("local", f"Decryption not supported for {algo.value}")

    # -- helpers -------------------------------------------------------

    @staticmethod
    def _row_to_metadata(raw_json: str) -> KeyMetadata:
        d = json.loads(raw_json)
        from datetime import datetime, timezone

        def _parse_dt(val):
            if val is None:
                return None
            return datetime.fromisoformat(val)

        return KeyMetadata(
            key_id=d["key_id"],
            alias=d.get("alias"),
            algorithm=KeyAlgorithm(d["algorithm"]),
            state=KeyState(d["state"]),
            provider=d.get("provider", "local"),
            created_at=_parse_dt(d["created_at"]),
            activated_at=_parse_dt(d.get("activated_at")),
            expires_at=_parse_dt(d.get("expires_at")),
            rotated_from=d.get("rotated_from"),
            rotation_count=d.get("rotation_count", 0),
            owner=d.get("owner", "system"),
            tags=d.get("tags", {}),
            description=d.get("description", ""),
        )
