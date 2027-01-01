"""The public keys below are only for the offline contract examples."""
import base64
import hashlib
import json
from pathlib import Path
import unittest

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

ROOT = Path(__file__).resolve().parents[1]


class AttestationExampleTests(unittest.TestCase):
    def test_examples_have_real_ml_dsa_65_attestations(self):
        keys = json.loads((ROOT / "tests/fixtures/attestation-public-keys.json").read_bytes())
        messages = ROOT / "examples/extensions/messages"
        files = [messages / "risk-hint.json", messages / "analysis-record.json",
                 messages / "audit-parquet.json", ROOT / "examples/extensions/notification-sidecar.json"]
        for path in files:
            with self.subTest(example=path.name):
                body = json.loads(path.read_bytes())
                info = body.pop("integrity")
                self.assertEqual(info["algorithm"], "ml-dsa-65")
                data = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
                digest = hashlib.sha256(data).hexdigest()
                self.assertEqual(info["payload_sha256"], digest)
                payload = "\n".join((info["domain"], digest, info["key_id"], info["signed_at"])).encode()
                public = base64.b64decode(keys[info["key_id"]], validate=True)
                signature = base64.b64decode(info["value"], validate=True)
                MLDSA65PublicKey.from_public_bytes(public).verify(signature, payload)
