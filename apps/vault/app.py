"""Confidential signing service.

Runs in an EKS confidential-sandbox. At start-up it pulls a KMS-sealed HMAC key
from S3 and unseals it with an attested kms:Decrypt. The key exists only in the
sandbox's memory; the service exposes signatures, never the key.

Endpoints
  GET /livez        process is up
  GET /healthz      ready once the key is unsealed (503 + reason otherwise)
  GET /attestation  PCRs from this sandbox's own attestation document (not secret)
  GET /sign?msg=..  HMAC-SHA256(msg) with the sealed key
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from attestation import AttestationSummary, AttestedRecipient, parse_attestation_document

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vault")

REGION = os.environ["AWS_REGION"]
BUCKET = os.environ["SEALED_BUCKET"]
OBJECT_KEY = os.environ.get("SEALED_OBJECT_KEY", "vault/signing-key.sealed")
KEY_ARN = os.environ["KMS_KEY_ARN"]
ENCRYPTION_CONTEXT = {"purpose": "vault-signing-key"}
PORT = int(os.environ.get("PORT", "8080"))


class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.key: Optional[bytes] = None
        self.error: Optional[str] = "not unsealed yet"
        self.attestation: Optional[AttestationSummary] = None


STATE = State()


def unseal_once() -> None:
    cfg = Config(region_name=REGION, retries={"max_attempts": 5, "mode": "standard"})
    s3 = boto3.client("s3", config=cfg)
    kms = boto3.client("kms", config=cfg)

    sealed = s3.get_object(Bucket=BUCKET, Key=OBJECT_KEY)["Body"].read()
    log.info("fetched sealed key s3://%s/%s (%d bytes)", BUCKET, OBJECT_KEY, len(sealed))

    with AttestedRecipient() as recipient:
        summary = parse_attestation_document(recipient.document)
        with STATE.lock:
            STATE.attestation = summary
        log.info("attestation: module=%s PCR8=%s… PCR17=%s", summary.module_id,
                 summary.pcrs.get(8, "?")[:16], summary.pcrs.get(17, "?"))

        resp = kms.decrypt(
            CiphertextBlob=sealed,
            KeyId=KEY_ARN,
            EncryptionContext=ENCRYPTION_CONTEXT,
            Recipient=recipient.kms_recipient,
        )
        # With a Recipient, KMS must not return plaintext; refuse if it does, and
        # refuse answers from any key other than the one we pinned.
        if resp.get("Plaintext"):
            raise RuntimeError("KMS returned Plaintext despite Recipient; refusing")
        if resp.get("KeyId") != KEY_ARN:
            raise RuntimeError(f"response came from unexpected key {resp.get('KeyId')}")
        envelope = resp["CiphertextForRecipient"]
        log.info("kms: CiphertextForRecipient %dB, no plaintext field", len(envelope))
        key = recipient.decrypt(envelope)

    fingerprint = hashlib.sha256(b"vault-fingerprint:" + key).hexdigest()[:16]
    with STATE.lock:
        STATE.key, STATE.error = key, None
    log.info("signing key unsealed inside the sandbox (%d bytes, fingerprint %s)", len(key), fingerprint)


def unseal_forever() -> None:
    delay = 2.0
    while True:
        try:
            unseal_once()
            return
        except ClientError as e:
            err = e.response.get("Error", {})
            msg = f"{err.get('Code')}: {err.get('Message')}"
        except (BotoCoreError, OSError, RuntimeError, ValueError) as e:
            msg = f"{type(e).__name__}: {e}"
        with STATE.lock:
            STATE.error = msg
        log.error("unseal failed, retrying in %.0fs: %s", delay, msg)
        time.sleep(delay)
        delay = min(delay * 2, 60.0)


class Handler(BaseHTTPRequestHandler):
    server_version = "vault/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:  # quieter access log
        log.debug("%s %s", self.address_string(), fmt % args)

    def _json(self, code: int, body: dict[str, Any]) -> None:
        data = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        with STATE.lock:
            key, error, att = STATE.key, STATE.error, STATE.attestation

        if url.path == "/livez":
            return self._json(200, {"ok": True})
        if url.path == "/healthz":
            return self._json(200, {"ready": True}) if key else self._json(503, {"ready": False, "reason": error})
        if url.path == "/attestation":
            if not att:
                return self._json(503, {"reason": error})
            return self._json(200, {
                "note": "parsed locally for display; KMS verifies the signature",
                "module_id": att.module_id,
                "timestamp_ms": att.timestamp_ms,
                "digest": att.digest,
                "pcr8": att.pcrs.get(8),
                "pcr17": att.pcrs.get(17),
                "nonzero_pcrs": {k: v for k, v in sorted(att.pcrs.items()) if set(v) != {"0"}},
            })
        if url.path == "/sign":
            if not key:
                return self._json(503, {"reason": error})
            msg = (parse_qs(url.query).get("msg") or [""])[0]
            sig = hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()
            return self._json(200, {"msg": msg, "hmac_sha256": sig})
        return self._json(404, {"error": "not found"})


def main() -> None:
    threading.Thread(target=unseal_forever, name="unseal", daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)  # 0.0.0.0 so port-forward works
    log.info("listening on :%d", PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
