from __future__ import annotations

import hashlib
import hmac
import json
import sys
import tempfile
import unittest
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent.parent / "lib"
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from daedaluswallet import engine  # noqa: E402

SALT = "daedalus-test-salt"
ITERATIONS = 512
HASH_NAME = "sha256"
PASSPHRASE = "correct-horse-battery"


def _key(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac(
        HASH_NAME,
        passphrase.encode("utf-8"),
        SALT.encode("utf-8"),
        ITERATIONS,
        dklen=32,
    )


def _entry(key: bytes, entry_id: str, label: str, path: str, payload: str) -> dict:
    plaintext = payload.encode("utf-8")
    stream = engine._keystream(key, len(plaintext), HASH_NAME)
    ciphertext = bytes(left ^ right for left, right in zip(plaintext, stream))
    mac = hmac.new(key, HASH_NAME.encode("ascii"), HASH_NAME)
    mac.update(entry_id.encode("utf-8"))
    mac.update(b"\x00")
    mac.update(path.encode("utf-8"))
    mac.update(b"\x00")
    mac.update(plaintext)
    return {
        "id": entry_id,
        "label": label,
        "path": path,
        "ciphertext": ciphertext.hex(),
        "digest": mac.hexdigest(),
    }


def _vault_document() -> dict:
    key = _key(PASSPHRASE)
    verifier = hmac.new(key, b"daedalus-vault-verifier", HASH_NAME).hexdigest()
    return {
        "format": engine.VAULT_FORMAT,
        "hash": HASH_NAME,
        "iterations": ITERATIONS,
        "salt": SALT,
        "verifier": verifier,
        "entries": [
            _entry(key, "acct-0", "Primary", "m/1852'/1815'/0'/0/0", "account zero payload"),
            _entry(key, "acct-1", "Savings", "m/1852'/1815'/1'/0/4", "account one payload"),
        ],
    }


class DerivationPathTests(unittest.TestCase):
    def test_parse_and_render_round_trip(self) -> None:
        parsed = engine.DerivationPath.parse("m/1852'/1815'/0'/0/0")
        self.assertEqual(parsed.purpose, 1852)
        self.assertEqual(parsed.coin_type, 1815)
        self.assertEqual(parsed.account, 0)
        self.assertEqual(parsed.render(), "m/1852'/1815'/0'/0/0")

    def test_rejects_malformed_path(self) -> None:
        with self.assertRaises(engine.RecoveryError):
            engine.DerivationPath.parse("m/1852'/1815'/0'")


class VaultRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vault = engine.parse_vault(_vault_document())

    def test_recover_finds_matching_candidate(self) -> None:
        found = engine.recover_vault(self.vault, ["wrong-one", PASSPHRASE, "wrong-two"])
        self.assertEqual(found, PASSPHRASE)
        self.assertIsNone(engine.recover_vault(self.vault, ["wrong-one", "wrong-two"]))

    def test_restore_decrypts_entries_and_writes_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "restore.json"
            restored = engine.restore_vault(self.vault, PASSPHRASE, out)
            self.assertEqual(len(restored), 2)
            self.assertEqual(restored[0]["payload"], "account zero payload")
            self.assertEqual(restored[1]["path"], "m/1852'/1815'/1'/0/4")
            document = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(document["format"], "daedalus-restore/1")
            self.assertEqual(len(document["entries"]), 2)

    def test_restore_rejects_wrong_passphrase(self) -> None:
        with self.assertRaises(engine.RecoveryError):
            engine.restore_vault(self.vault, "not-the-passphrase")

    def test_export_derivation_paths_uses_requested_account(self) -> None:
        paths = engine.export_derivation_paths(self.vault, account=7)
        self.assertEqual(
            paths,
            ["m/1852'/1815'/7'/0/0", "m/1852'/1815'/7'/0/4"],
        )

    def test_cli_inspect_reports_entry_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            path.write_text(json.dumps(_vault_document()), encoding="utf-8")
            self.assertEqual(engine.run(["inspect", str(path)]), 0)


if __name__ == "__main__":
    unittest.main()
