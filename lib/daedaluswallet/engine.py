"""Offline recovery engine for Daedalus-style wallet vault files.

The engine works on a small JSON vault format that mirrors the shape of a
Daedalus backup: a header with KDF parameters and a list of encrypted
entries. Everything here is deterministic and strictly offline.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

VAULT_FORMAT = "daedalus-vault/1"
DEFAULT_KDF_ITERATIONS = 4096
DEFAULT_DERIVATION_PREFIX = "1852'/1815'"
SUPPORTED_HASHES = ("sha256", "sha512")


class RecoveryError(Exception):
    """Raised when a vault cannot be read, unlocked or restored."""


@dataclass(frozen=True)
class DerivationPath:
    """A BIP44-style hardened derivation path for a wallet account."""

    purpose: int
    coin_type: int
    account: int
    chain: int
    index: int

    def render(self) -> str:
        parts = [
            f"{self.purpose}'",
            f"{self.coin_type}'",
            f"{self.account}'",
            str(self.chain),
            str(self.index),
        ]
        return "m/" + "/".join(parts)

    @classmethod
    def parse(cls, text: str) -> "DerivationPath":
        raw = text.strip()
        if raw.startswith("m/"):
            raw = raw[2:]
        fields = [part for part in raw.split("/") if part]
        if len(fields) != 5:
            raise RecoveryError(f"derivation path must have 5 levels: {text!r}")
        numbers: List[int] = []
        for part in fields:
            hardened = part.endswith("'")
            body = part[:-1] if hardened else part
            if not body.isdigit():
                raise RecoveryError(f"invalid derivation level: {part!r}")
            value = int(body)
            if value < 0 or value >= 2**31:
                raise RecoveryError(f"derivation level out of range: {part!r}")
            numbers.append(value)
        return cls(*numbers)


@dataclass(frozen=True)
class VaultEntry:
    """One encrypted vault entry with its derivation path metadata."""

    entry_id: str
    label: str
    path: str
    ciphertext: str
    digest: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "id": self.entry_id,
            "label": self.label,
            "path": self.path,
            "ciphertext": self.ciphertext,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class Vault:
    """Parsed vault header plus its encrypted entries."""

    format: str
    hash_name: str
    iterations: int
    salt: str
    verifier: str
    entries: Sequence[VaultEntry] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "format": self.format,
            "hash": self.hash_name,
            "iterations": self.iterations,
            "salt": self.salt,
            "verifier": self.verifier,
            "entries": [entry.to_dict() for entry in self.entries],
        }


def _hash_factory(name: str):
    if name not in SUPPORTED_HASHES:
        raise RecoveryError(f"unsupported hash algorithm: {name!r}")
    return lambda data=b"": hashlib.new(name, data)


def _keystream(key: bytes, size: int, hash_name: str) -> bytes:
    """Expand a key into a deterministic XOR keystream using HMAC blocks."""
    blocks: List[bytes] = []
    produced = 0
    counter = 0
    while produced < size:
        mac = hmac.new(key, counter.to_bytes(4, "big"), hash_name).digest()
        blocks.append(mac)
        produced += len(mac)
        counter += 1
    return b"".join(blocks)[:size]


def _xor(data: bytes, key: bytes, hash_name: str) -> bytes:
    stream = _keystream(key, len(data), hash_name)
    return bytes(left ^ right for left, right in zip(data, stream))


def _derive_key(passphrase: str, salt: str, iterations: int, hash_name: str) -> bytes:
    if iterations < 1:
        raise RecoveryError("iterations must be a positive integer")
    return hashlib.pbkdf2_hmac(
        hash_name,
        passphrase.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
        dklen=32,
    )


def _verifier_for(key: bytes, hash_name: str) -> str:
    return hmac.new(key, b"daedalus-vault-verifier", hash_name).hexdigest()


def _entry_digest(key: bytes, entry_id: str, path: str, plaintext: bytes, hash_name: str) -> str:
    mac = hmac.new(key, hash_name.encode("ascii"), hash_name)
    mac.update(entry_id.encode("utf-8"))
    mac.update(b"\x00")
    mac.update(path.encode("utf-8"))
    mac.update(b"\x00")
    mac.update(plaintext)
    return mac.hexdigest()


def _require_str(mapping: Dict[str, object], key: str, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str):
        raise RecoveryError(f"{context}: field {key!r} must be a string")
    return value


def _require_int(mapping: Dict[str, object], key: str, context: str) -> int:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecoveryError(f"{context}: field {key!r} must be an integer")
    return value


def load_vault(path: Path) -> Vault:
    """Read and structurally validate a vault file from disk."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RecoveryError(f"cannot read vault file: {exc}") from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RecoveryError(f"vault file is not valid JSON: {exc}") from exc
    return parse_vault(document)


def parse_vault(document: object) -> Vault:
    """Validate an already-decoded vault document."""
    if not isinstance(document, dict):
        raise RecoveryError("vault document must be a JSON object")
    fmt = _require_str(document, "format", "vault")
    if fmt != VAULT_FORMAT:
        raise RecoveryError(f"unsupported vault format: {fmt!r}")
    hash_name = _require_str(document, "hash", "vault")
    if hash_name not in SUPPORTED_HASHES:
        raise RecoveryError(f"unsupported hash algorithm: {hash_name!r}")
    iterations = _require_int(document, "iterations", "vault")
    salt = _require_str(document, "salt", "vault")
    verifier = _require_str(document, "verifier", "vault")
    raw_entries = document.get("entries")
    if not isinstance(raw_entries, list):
        raise RecoveryError("vault: field 'entries' must be a list")
    entries: List[VaultEntry] = []
    seen_ids = set()
    for position, raw_entry in enumerate(raw_entries):
        context = f"entry[{position}]"
        if not isinstance(raw_entry, dict):
            raise RecoveryError(f"{context}: must be a JSON object")
        entry = VaultEntry(
            entry_id=_require_str(raw_entry, "id", context),
            label=_require_str(raw_entry, "label", context),
            path=_require_str(raw_entry, "path", context),
            ciphertext=_require_str(raw_entry, "ciphertext", context),
            digest=_require_str(raw_entry, "digest", context),
        )
        DerivationPath.parse(entry.path)
        if entry.entry_id in seen_ids:
            raise RecoveryError(f"duplicate entry id: {entry.entry_id!r}")
        seen_ids.add(entry.entry_id)
        entries.append(entry)
    return Vault(
        format=fmt,
        hash_name=hash_name,
        iterations=iterations,
        salt=salt,
        verifier=verifier,
        entries=tuple(entries),
    )


def recover_vault(vault: Vault, candidates: Iterable[str]) -> Optional[str]:
    """Return the first candidate passphrase that unlocks the vault."""
    for candidate in candidates:
        key = _derive_key(candidate, vault.salt, vault.iterations, vault.hash_name)
        if hmac.compare_digest(_verifier_for(key, vault.hash_name), vault.verifier):
            return candidate
    return None


def _decrypt_entry(vault: Vault, key: bytes, entry: VaultEntry) -> bytes:
    try:
        ciphertext = bytes.fromhex(entry.ciphertext)
    except ValueError as exc:
        raise RecoveryError(f"entry {entry.entry_id!r}: ciphertext is not hex") from exc
    plaintext = _xor(ciphertext, key, vault.hash_name)
    expected = _entry_digest(key, entry.entry_id, entry.path, plaintext, vault.hash_name)
    if not hmac.compare_digest(expected, entry.digest):
        raise RecoveryError(f"entry {entry.entry_id!r}: integrity check failed")
    return plaintext


def restore_vault(
    vault: Vault,
    passphrase: str,
    destination: Optional[Path] = None,
) -> List[Dict[str, str]]:
    """Decrypt every entry of an unlocked vault and optionally write a restore file."""
    key = _derive_key(passphrase, vault.salt, vault.iterations, vault.hash_name)
    if not hmac.compare_digest(_verifier_for(key, vault.hash_name), vault.verifier):
        raise RecoveryError("vault passphrase does not match the verifier")
    restored: List[Dict[str, str]] = []
    for entry in vault.entries:
        plaintext = _decrypt_entry(vault, key, entry)
        restored.append(
            {
                "id": entry.entry_id,
                "label": entry.label,
                "path": entry.path,
                "payload": plaintext.decode("utf-8", errors="replace"),
            }
        )
    if destination is not None:
        payload = {
            "format": "daedalus-restore/1",
            "source_format": vault.format,
            "entries": restored,
        }
        try:
            destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            raise RecoveryError(f"cannot write restore file: {exc}") from exc
    return restored


def export_derivation_paths(vault: Vault, account: int = 0) -> List[str]:
    """Return the canonical derivation paths for every vault entry."""
    if account < 0 or account >= 2**31:
        raise RecoveryError("account index out of range")
    exported: List[str] = []
    for entry in vault.entries:
        parsed = DerivationPath.parse(entry.path)
        exported.append(
            DerivationPath(
                purpose=parsed.purpose,
                coin_type=parsed.coin_type,
                account=account,
                chain=parsed.chain,
                index=parsed.index,
            ).render()
        )
    return exported


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="daedalus-wallet-recovery",
        description="Offline Daedalus wallet vault recovery toolkit.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_cmd = subparsers.add_parser("inspect", help="summarize a vault file")
    inspect_cmd.add_argument("vault", type=Path)

    recover_cmd = subparsers.add_parser("recover", help="recover the vault passphrase")
    recover_cmd.add_argument("vault", type=Path)
    recover_cmd.add_argument("--candidate", action="append", default=[])
    recover_cmd.add_argument("--candidates-file", type=Path)

    restore_cmd = subparsers.add_parser("restore", help="decrypt vault entries")
    restore_cmd.add_argument("vault", type=Path)
    restore_cmd.add_argument("--passphrase", required=True)
    restore_cmd.add_argument("--out", type=Path)

    export_cmd = subparsers.add_parser("export-paths", help="export derivation paths")
    export_cmd.add_argument("vault", type=Path)
    export_cmd.add_argument("--account", type=int, default=0)
    export_cmd.add_argument("--out", type=Path)

    return parser


def _collect_candidates(args: argparse.Namespace) -> List[str]:
    candidates = list(args.candidate or [])
    if args.candidates_file is not None:
        try:
            lines = args.candidates_file.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise RecoveryError(f"cannot read candidate file: {exc}") from exc
        candidates.extend(line.strip() for line in lines if line.strip())
    return candidates


def run(argv: Optional[Sequence[str]] = None) -> int:
    """Execute a CLI invocation and return a process exit code."""
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        vault = load_vault(args.vault)
        if args.command == "inspect":
            summary = {
                "format": vault.format,
                "hash": vault.hash_name,
                "iterations": vault.iterations,
                "entries": len(vault.entries),
                "paths": [entry.path for entry in vault.entries],
            }
            print(json.dumps(summary, indent=2))
            return 0
        if args.command == "recover":
            found = recover_vault(vault, _collect_candidates(args))
            if found is None:
                print("no candidate passphrase unlocked the vault", file=sys.stderr)
                return 1
            print(json.dumps({"recovered": True, "entry_count": len(vault.entries)}))
            return 0
        if args.command == "restore":
            restored = restore_vault(vault, args.passphrase, args.out)
            print(json.dumps({"restored": len(restored), "out": str(args.out) if args.out else None}))
            return 0
        if args.command == "export-paths":
            paths = export_derivation_paths(vault, account=args.account)
            if args.out is not None:
                try:
                    args.out.write_text("\n".join(paths) + "\n", encoding="utf-8")
                except OSError as exc:
                    raise RecoveryError(f"cannot write path export: {exc}") from exc
            print(json.dumps({"paths": paths}, indent=2))
            return 0
        raise RecoveryError(f"unknown command: {args.command!r}")
    except RecoveryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main() -> None:
    """Console entry point for the daedalus-wallet-recovery script."""
    raise SystemExit(run())


if __name__ == "__main__":
    main()
