# KeyHaven

A provider-agnostic **Key Management System** for generating, rotating, auditing, and destroying cryptographic keys across local, cloud, and hybrid environments.

Built around the principle that key lifecycle management should be **portable** — the same CLI and API should work whether keys live in a local SQLite vault, AWS KMS, or Azure Key Vault. Swap the provider, keep the workflow.

```
$ keyhaven generate --algorithm aes-256-gcm --alias api-encryption --ttl 365
Generated key: 7a3f9c1d2e4b...
  Algorithm:  aes-256-gcm
  State:      active
  Provider:   local
  Alias:      api-encryption
  Expires:    2027-03-04T12:00:00+00:00

$ keyhaven rotate 7a3f9c1d2e4b
Rotated: 7a3f9c1d2e4b… -> b8d2e6f1a09c...
  Rotation count: 1

$ keyhaven audit verify
Audit chain intact (14 records verified).
```

---

## Why This Exists

Most teams either hard-code secrets, rely entirely on a single cloud provider's KMS, or duct-tape rotation scripts together. KeyHaven sits in the middle:

- **Multi-provider**: one interface, multiple backends. Start local, graduate to cloud.
- **Lifecycle-aware**: keys follow NIST SP 800-57 states (Pre-Active → Active → Deactivated → Compromised → Destroyed) with enforced transition rules.
- **Auditable**: every operation is recorded in a chain-hashed append-only log — tamper with one record and the chain breaks.
- **Rotation-first**: declarative policies evaluate on schedule and rotate keys automatically when they age out or approach expiry.

---

## Architecture

```
┌──────────────────────────────────────────────────────┐
│                      CLI (Click)                     │
├──────────────────────────────────────────────────────┤
│                    KeyEngine                         │
│         (lifecycle state machine, routing,           │
│          encryption/decryption delegation)           │
├────────────┬────────────┬────────────────────────────┤
│   Local    │  AWS KMS   │   Azure Key Vault          │
│  Provider  │  Provider  │     Provider               │
│ (SQLite +  │ (boto3 +   │  (azure-identity +         │
│  envelope  │  CMK/data  │   keyvault-keys)           │
│  encrypt)  │  keys)     │                            │
├────────────┴────────────┴────────────────────────────┤
│              Rotation Scheduler                      │
│       (policy evaluation, age/expiry checks)         │
├──────────────────────────────────────────────────────┤
│              Audit Logger                            │
│     (chain-hashed SQLite, JSONL export for SIEM)     │
└──────────────────────────────────────────────────────┘
```

### Core Components

| Component | Responsibility |
|---|---|
| **`core/models.py`** | Domain models — `KeyMetadata`, `KeyMaterial`, `KeyState` enum with NIST SP 800-57 transition rules |
| **`core/engine.py`** | Central orchestrator — generates, retrieves, transitions, encrypts, decrypts, rotates, sweeps expired keys |
| **`providers/base.py`** | Abstract provider contract — every backend implements `generate`, `get`, `encrypt`, `decrypt`, `destroy_material` |
| **`providers/local.py`** | SQLite vault with envelope encryption (master key derived via PBKDF2-SHA256, 600k iterations) |
| **`providers/aws_kms.py`** | AWS KMS wrapper — CMK management, `GenerateDataKey`, envelope encryption via AWS APIs |
| **`providers/azure_keyvault.py`** | Azure Key Vault wrapper — RSA/EC key creation, `CryptographyClient` encrypt/decrypt |
| **`audit/logger.py`** | Append-only audit trail with SHA-256 chain hashing, JSONL export, integrity verification |
| **`rotation/scheduler.py`** | Declarative rotation policies — max age, expiry warning, tag selectors, rotation count ceiling |
| **`cli/main.py`** | Click-based CLI — `generate`, `list`, `inspect`, `rotate`, `encrypt`, `decrypt`, `audit`, `policy`, `sweep` |

### Key State Machine (NIST SP 800-57)

```
                ┌─────────────┐
                │  Pre-Active  │
                └──────┬──────┘
                       │ activate
                       ▼
                ┌─────────────┐
         ┌──────│   Active     │──────┐
         │      └──────┬──────┘      │
         │             │              │
    compromise    deactivate      destroy
         │             │              │
         ▼             ▼              │
  ┌─────────────┐ ┌──────────┐       │
  │ Compromised │ │Deactivated│      │
  └──────┬──────┘ └─────┬────┘       │
         │              │             │
     destroy         destroy          │
         │              │             │
         ▼              ▼             ▼
         ┌─────────────────────────────┐
         │          Destroyed           │
         └─────────────────────────────┘
```

Invalid transitions (e.g., `Deactivated → Active`) raise `KeyStateError`. The state machine is enforced at the engine level, not the provider level, so it applies uniformly regardless of backend.

---

## Supported Algorithms

| Algorithm | Type | Key Size | Use Case |
|---|---|---|---|
| `aes-256-gcm` | Symmetric | 256-bit | Encryption at rest (default) |
| `aes-128-gcm` | Symmetric | 128-bit | Lightweight symmetric encryption |
| `chacha20-poly1305` | Symmetric | 256-bit | High-throughput stream encryption |
| `rsa-2048` | Asymmetric | 2048-bit | Encryption, key wrapping |
| `rsa-4096` | Asymmetric | 4096-bit | High-security RSA operations |
| `ec-p256` | Asymmetric | 256-bit | ECDSA signatures, ECDH key agreement |
| `ec-p384` | Asymmetric | 384-bit | Higher-security elliptic curve operations |

---

## Installation

```bash
# Core (local provider only)
pip install -e .

# With AWS KMS support
pip install -e ".[aws]"

# With Azure Key Vault support
pip install -e ".[azure]"

# Everything
pip install -e ".[all]"

# Development
pip install -e ".[dev]"
```

### Configuration

KeyHaven reads configuration from three layers (highest precedence first):

1. **Environment variables** — `KEYHAVEN_PROVIDER`, `KEYHAVEN_VAULT_PATH`, `KEYHAVEN_MASTER_PASSPHRASE`, etc.
2. **YAML config file** — pass `--config keyhaven.yaml` to the CLI
3. **Built-in defaults** — local provider, sensible rotation thresholds

```bash
# Minimal setup (local provider)
export KEYHAVEN_MASTER_PASSPHRASE="your-strong-passphrase-here"
keyhaven generate --algorithm aes-256-gcm --alias my-first-key

# AWS KMS
export KEYHAVEN_PROVIDER=aws-kms
export KEYHAVEN_AWS_REGION=us-east-1
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...

# Azure Key Vault
export KEYHAVEN_PROVIDER=azure-keyvault
export KEYHAVEN_AZURE_VAULT_URL=https://my-vault.vault.azure.net
```

See [`keyhaven.example.yaml`](keyhaven.example.yaml) for a full configuration reference.

---

## CLI Reference

### Key Operations

```bash
# Generate keys
keyhaven generate --algorithm aes-256-gcm --alias app-key --owner backend-team --ttl 365
keyhaven generate --algorithm rsa-4096 --alias signing-key --tag env=prod --tag tier=critical

# List and inspect
keyhaven list
keyhaven list --state active --json-output
keyhaven inspect <key-id>

# Encrypt and decrypt files
keyhaven encrypt <key-id> --input secrets.json --output secrets.enc
keyhaven decrypt <key-id> --input secrets.enc --output secrets.json
```

### Key Lifecycle

```bash
keyhaven activate <key-id>
keyhaven deactivate <key-id>
keyhaven destroy <key-id>          # requires confirmation
keyhaven rotate <key-id> --ttl 90
keyhaven sweep                     # deactivate all expired keys
```

### Rotation Policies

```bash
keyhaven policy run --dry-run              # evaluate without rotating
keyhaven policy run --max-age 90           # rotate keys older than 90 days
```

### Audit

```bash
keyhaven audit log --last 50
keyhaven audit log --key-id <key-id> --json-output
keyhaven audit verify                      # verify chain integrity
keyhaven audit export --output audit.jsonl  # SIEM-ready export
```

---

## Audit Chain Integrity

Every audit record includes:
- SHA-256 hash of the previous record (`prev_hash`)
- SHA-256 hash of its own content + `prev_hash` (`record_hash`)

This forms a hash chain similar to a blockchain. If any record is modified, deleted, or inserted out of order, `keyhaven audit verify` will detect the inconsistency.

```
genesis → record_1 → record_2 → record_3 → ...
           hash(1)    hash(2)    hash(3)
           ↑prev=     ↑prev=     ↑prev=
           genesis     hash(1)    hash(2)
```

---

## Running Tests

```bash
pip install -e ".[dev]"
pytest -v
pytest --cov=keyhaven --cov-report=term-missing
```

---

## Docker

```bash
docker build -t keyhaven .
docker run --rm -e KEYHAVEN_MASTER_PASSPHRASE=demo-passphrase keyhaven generate --algorithm aes-256-gcm
docker run --rm -v keyhaven-data:/app/data -e KEYHAVEN_MASTER_PASSPHRASE=demo-passphrase keyhaven list
```

---

## Project Structure

```
KeyHaven/
├── keyhaven/
│   ├── core/
│   │   ├── models.py          # Domain models, key state machine
│   │   ├── engine.py          # Central orchestrator
│   │   └── exceptions.py      # Exception hierarchy
│   ├── providers/
│   │   ├── base.py            # Abstract provider interface
│   │   ├── local.py           # SQLite + envelope encryption
│   │   ├── aws_kms.py         # AWS KMS integration
│   │   └── azure_keyvault.py  # Azure Key Vault integration
│   ├── audit/
│   │   └── logger.py          # Chain-hashed audit trail
│   ├── rotation/
│   │   └── scheduler.py       # Policy-driven rotation engine
│   ├── cli/
│   │   └── main.py            # Click CLI
│   ├── config/
│   │   └── settings.py        # Layered configuration
│   └── utils/
│       └── crypto.py          # Shared cryptographic utilities
├── tests/
│   └── unit/
│       ├── test_models.py     # 11 tests — state machine, metadata, algorithms
│       ├── test_engine.py     # 17 tests — generation, lifecycle, encrypt/decrypt, rotation
│       ├── test_audit.py      # 8 tests  — chain integrity, querying, export
│       ├── test_rotation.py   # 7 tests  — policy evaluation, dry-run, execution
│       └── test_cli.py        # 11 tests — end-to-end CLI commands
├── .github/workflows/ci.yml   # CI: lint, type-check, test (3.11/3.12/3.13), security scan, Docker
├── Dockerfile
├── pyproject.toml
├── keyhaven.example.yaml
└── LICENSE
```

---

## Known Limitations and Trade-offs

These are deliberate scope decisions, not oversights. Each would be addressed differently depending on deployment context.

| Area | Current State | Trade-off Rationale |
|---|---|---|
| **Master key storage** | Derived from passphrase via PBKDF2. Sits in process memory during runtime. | Acceptable for local dev/single-node. Production should use HSM-backed master keys or cloud KMS envelope encryption. |
| **No HSM integration** | All local crypto is software-based (Python `cryptography` library). | HSMs (PKCS#11, CloudHSM) would be a provider — the architecture supports it, but hardware dependencies are out of scope for v0.1. |
| **SQLite concurrency** | Single-writer model. No WAL mode or connection pooling. | Fine for CLI and single-process workloads. Multi-instance deployments should front it with a proper database (Postgres) or use cloud providers exclusively. |
| **No key escrow or recovery** | If the master passphrase is lost, the local vault is unrecoverable. | By design — key escrow introduces custodial risk. Document your passphrase management process separately. |
| **Cloud provider metadata** | AWS/Azure providers store metadata in-memory, not persisted across restarts. | Cloud providers own the key material — KeyHaven metadata should be backed by a persistent store (planned for v0.2). |
| **No mTLS or network API** | CLI-only, no REST/gRPC server. | KeyHaven is a library and CLI tool, not a network service. A REST layer can be built on top of `KeyEngine` without modifying internals. |
| **Audit log not signed** | Chain-hashed but not cryptographically signed. | Chain hashing detects tampering; signing would prove _who_ tampered. Adding Ed25519 signing is straightforward but requires its own key management (chicken-and-egg). |
| **No key versioning** | Rotation creates a new key and deactivates the old one. No version-aware decrypt. | Simplifies the model. Version-aware decryption (try current key, fall back to predecessors) is planned. |
| **In-memory secret exposure** | Python GC may not immediately release sensitive bytes. `wipe()` is best-effort. | Language-level constraint. For zero-residue guarantees, wrap the crypto layer in a C extension or use a subprocess boundary. |

---

## Security Considerations

- **PBKDF2 with 600,000 iterations** for master key derivation (meets OWASP 2024 minimum for SHA-256)
- **AES-256-GCM envelope encryption** wraps all key material in the local vault
- **96-bit random nonces** for every encryption operation (GCM and ChaCha20)
- **OAEP-SHA256 padding** for all RSA operations (no PKCS#1 v1.5)
- **Constant-time comparison** utilities available for derived secrets
- **No secret material in logs** — audit records reference key IDs, never raw bytes
- **State machine enforcement** prevents using destroyed or expired keys for encryption
- Secret material `wipe()` overwrites buffers before releasing references

---

## Future Improvements

Tracked here as a roadmap — contributions welcome.

- [ ] **HashiCorp Vault provider** — integrate with Vault's Transit secrets engine
- [ ] **GCP Cloud KMS provider** — complete the three major cloud providers
- [ ] **REST/gRPC API layer** — expose `KeyEngine` as a network service with mTLS authentication
- [ ] **Key versioning and version-aware decryption** — decrypt with predecessor keys when the active key doesn't match
- [ ] **Persistent metadata store for cloud providers** — PostgreSQL or SQLite-backed metadata for AWS/Azure providers
- [ ] **HSM integration (PKCS#11)** — hardware-backed key generation and storage via `python-pkcs11`
- [ ] **Ed25519-signed audit records** — move from chain hashing to full cryptographic non-repudiation
- [ ] **SIEM webhook integration** — push audit events to Splunk, Elastic, or Datadog in real time
- [ ] **Multi-tenant support** — namespace isolation for keys, policies, and audit trails
- [ ] **Key import/export (BYOK)** — import externally generated keys with provenance tracking
- [ ] **Scheduled rotation via cron/systemd** — daemon mode for continuous policy enforcement
- [ ] **Web dashboard** — read-only visibility into key inventory, rotation status, and audit trail
- [ ] **Backup and disaster recovery** — encrypted vault snapshots with point-in-time restore

---

## License

MIT
