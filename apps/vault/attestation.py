"""Attested KMS recipient for workloads running in an EKS confidential-sandbox.

Flow (same shape as Nitro Enclaves):
  1. Generate an ephemeral RSA key pair inside the sandbox.
  2. Ask the Nitro Secure Module (/dev/nsm) for a signed attestation document
     that embeds the public key. The document carries the sandbox PCRs,
     including PCR17 (hash of the pod's Cedar policy) and PCR8 (guest image signer).
  3. Call kms:Decrypt with Recipient={AttestationDocument, RSAES_OAEP_SHA_256}.
     KMS checks the key policy's kms:RecipientAttestation:* conditions and, if
     they match, returns CiphertextForRecipient (a CMS EnvelopedData encrypted
     to our public key) instead of Plaintext.
  4. Unwrap that envelope here. The plaintext only ever exists in sandbox memory.

The EKS user guide does not document the guest-side NSM call; the device
(/dev/nsm), ioctl and CBOR request shape follow the open-source Nitro Enclaves
NSM API (aws-nitro-enclaves-nsm-api), as AWS's own sample does.

Only the Python standard library and `cryptography` are used: the CBOR and DER
handling below is deliberately minimal, so the image pinned by the Cedar policy
has as few third-party packages as possible.
"""

from __future__ import annotations

import ctypes
import fcntl
import os
import struct
from dataclasses import dataclass
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ============================================================== minimal CBOR

class CborError(ValueError):
    pass


def cbor_dumps(obj: Any) -> bytes:
    """Encode the small subset of CBOR needed for NSM requests."""

    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for ai, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
            if n < 1 << (8 * struct.calcsize(fmt)):
                return bytes([major << 5 | ai]) + struct.pack(fmt, n)
        raise CborError("integer too large")

    if obj is None:
        return b"\xf6"
    if obj is True:
        return b"\xf5"
    if obj is False:
        return b"\xf4"
    if isinstance(obj, int):
        return head(0, obj) if obj >= 0 else head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        return head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(obj, (list, tuple)):
        return head(4, len(obj)) + b"".join(cbor_dumps(x) for x in obj)
    if isinstance(obj, dict):
        return head(5, len(obj)) + b"".join(cbor_dumps(k) + cbor_dumps(v) for k, v in obj.items())
    raise CborError(f"cannot encode {type(obj).__name__}")


def cbor_loads(data: bytes) -> Any:
    value, end = _cbor_item(memoryview(bytes(data)), 0)
    if end != len(data):
        raise CborError("trailing bytes after CBOR item")
    return value


_BREAK = object()


def _cbor_item(buf: memoryview, off: int) -> tuple[Any, int]:
    if off >= len(buf):
        raise CborError("truncated CBOR")
    ib = buf[off]
    off += 1
    major, ai = ib >> 5, ib & 0x1F

    if major == 7:
        if ai == 20:
            return False, off
        if ai == 21:
            return True, off
        if ai in (22, 23):
            return None, off
        if ai == 25:
            return _half(bytes(buf[off:off + 2])), off + 2
        if ai == 26:
            return struct.unpack(">f", buf[off:off + 4])[0], off + 4
        if ai == 27:
            return struct.unpack(">d", buf[off:off + 8])[0], off + 8
        if ai == 31:
            return _BREAK, off
        if ai < 24:
            return ai, off  # unassigned simple value
        if ai == 24:
            return buf[off], off + 1
        raise CborError(f"bad simple value {ai}")

    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        size = 1 << (ai - 24)
        if off + size > len(buf):
            raise CborError("truncated CBOR length")
        n = int.from_bytes(buf[off:off + size], "big")
        off += size
    elif ai == 31 and major in (2, 3, 4, 5):
        n = None  # indefinite length
    else:
        raise CborError(f"bad additional info {ai} for major {major}")

    if major == 0:
        return n, off
    if major == 1:
        return -1 - n, off
    if major in (2, 3):
        if n is None:
            chunks = []
            while True:
                chunk, off = _cbor_item(buf, off)
                if chunk is _BREAK:
                    break
                chunks.append(chunk)
            return (b"" if major == 2 else "").join(chunks), off
        if off + n > len(buf):
            raise CborError("truncated CBOR string")
        raw = bytes(buf[off:off + n])
        return (raw if major == 2 else raw.decode("utf-8")), off + n
    if major == 4:
        items = []
        while n is None or len(items) < n:
            item, off = _cbor_item(buf, off)
            if item is _BREAK:
                if n is not None:
                    raise CborError("unexpected break")
                break
            items.append(item)
        return items, off
    if major == 5:
        out: dict[Any, Any] = {}
        while n is None or len(out) < n:
            k, off = _cbor_item(buf, off)
            if k is _BREAK:
                if n is not None:
                    raise CborError("unexpected break")
                break
            v, off = _cbor_item(buf, off)
            out[k if not isinstance(k, list) else tuple(k)] = v
        return out, off
    if major == 6:  # tag: return the tagged value (e.g. COSE_Sign1 tag 18)
        return _cbor_item(buf, off)
    raise CborError(f"unknown major type {major}")


def _half(b: bytes) -> float:
    h = int.from_bytes(b, "big")
    exp, frac = (h >> 10) & 0x1F, h & 0x3FF
    val = frac * 2 ** -24 if exp == 0 else (float("inf") if exp == 31 else (1 + frac / 1024) * 2 ** (exp - 15))
    return -val if h & 0x8000 else val


# ======================================================= Nitro Secure Module

# _IOWR(0x0A, 0, struct nsm_message) where nsm_message = { iovec request; iovec response; }
NSM_IOCTL_REQUEST = 0xC0200A00
NSM_REQUEST_MAX = 0x1000
NSM_RESPONSE_MAX = 0x3000


class _IoVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


class _NsmMessage(ctypes.Structure):
    _fields_ = [("request", _IoVec), ("response", _IoVec)]


class NsmError(RuntimeError):
    pass


def nsm_attest(public_key: bytes, *, user_data: Optional[bytes] = None, nonce: Optional[bytes] = None,
               device: str = "/dev/nsm") -> bytes:
    """Return a signed attestation document (COSE_Sign1) embedding `public_key`."""
    request = cbor_dumps({"Attestation": {"user_data": user_data, "nonce": nonce, "public_key": public_key}})
    if len(request) > NSM_REQUEST_MAX:
        raise NsmError("NSM request too large")

    req_buf = ctypes.create_string_buffer(request, len(request))
    resp_buf = ctypes.create_string_buffer(NSM_RESPONSE_MAX)
    msg = _NsmMessage(
        _IoVec(ctypes.addressof(req_buf), len(request)),
        _IoVec(ctypes.addressof(resp_buf), NSM_RESPONSE_MAX),
    )
    try:
        fd = os.open(device, os.O_RDWR | os.O_CLOEXEC)
    except OSError as e:
        raise NsmError(
            f"cannot open {device}: {e}. Is this pod running with runtimeClassName: confidential-sandbox?"
        ) from e
    try:
        fcntl.ioctl(fd, NSM_IOCTL_REQUEST, msg, True)
    finally:
        os.close(fd)

    response = cbor_loads(resp_buf.raw[: msg.response.iov_len])
    if not isinstance(response, dict):
        raise NsmError(f"unexpected NSM response: {response!r}")
    if "Error" in response:
        raise NsmError(f"NSM error: {response['Error']}")
    doc = (response.get("Attestation") or {}).get("document")
    if not isinstance(doc, (bytes, bytearray)) or not doc:
        raise NsmError("NSM response has no attestation document")
    return bytes(doc)


@dataclass
class AttestationSummary:
    """Unverified view of an attestation document, for logging/diagnostics.

    KMS performs the real verification of the signature and certificate chain.
    """

    module_id: str
    timestamp_ms: int
    digest: str
    pcrs: dict[int, str]


def parse_attestation_document(doc: bytes) -> AttestationSummary:
    cose = cbor_loads(doc)
    if not (isinstance(cose, list) and len(cose) == 4 and isinstance(cose[2], (bytes, bytearray))):
        raise ValueError("attestation document is not a COSE_Sign1 structure")
    payload = cbor_loads(cose[2])
    pcrs = {int(k): bytes(v).hex() for k, v in (payload.get("pcrs") or {}).items()}
    return AttestationSummary(
        module_id=str(payload.get("module_id", "")),
        timestamp_ms=int(payload.get("timestamp", 0)),
        digest=str(payload.get("digest", "")),
        pcrs=pcrs,
    )


# ========================================================== minimal DER/CMS

# OIDs as DER content bytes.
OID_ENVELOPED_DATA = bytes.fromhex("2a864886f70d010703")  # 1.2.840.113549.1.7.3
OID_RSAES_OAEP = bytes.fromhex("2a864886f70d010107")      # 1.2.840.113549.1.1.7
OID_MGF1 = bytes.fromhex("2a864886f70d010108")            # 1.2.840.113549.1.1.8
OID_SHA256 = bytes.fromhex("608648016503040201")          # 2.16.840.1.101.3.4.2.1
OID_AES256_CBC = bytes.fromhex("60864801650304012a")      # 2.16.840.1.101.3.4.1.42


@dataclass
class _Tlv:
    tag: int
    buf: bytes
    start: int  # first content byte
    end: int    # one past last content byte

    @property
    def value(self) -> bytes:
        return self.buf[self.start:self.end]

    def children(self) -> list["_Tlv"]:
        out, off = [], self.start
        while off < self.end:
            tlv, off = _read_tlv(self.buf, off)
            out.append(tlv)
        return out


def _read_tlv(buf: bytes, off: int) -> tuple[_Tlv, int]:
    if off + 2 > len(buf):
        raise ValueError("truncated DER")
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        raise ValueError("high-tag-number form not supported")
    length = buf[off + 1]
    off += 2
    if length == 0x80:  # BER indefinite length: content runs until 00 00
        start = off
        while buf[off:off + 2] != b"\x00\x00":
            _, off = _read_tlv(buf, off)
            if off >= len(buf):
                raise ValueError("unterminated indefinite-length value")
        return _Tlv(tag, buf, start, off), off + 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or off + n > len(buf):
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    end = off + length
    if end > len(buf):
        raise ValueError("DER value overruns buffer")
    return _Tlv(tag, buf, off, end), end


def _expect(tlv: _Tlv, tag: int, what: str) -> _Tlv:
    if tlv.tag != tag:
        raise ValueError(f"{what}: expected tag 0x{tag:02x}, got 0x{tlv.tag:02x}")
    return tlv


def _octets(tlv: _Tlv) -> bytes:
    """OCTET STRING content, primitive (0x04/0x80) or constructed (0x24/0xA0)."""
    if tlv.tag in (0x04, 0x80):
        return tlv.value
    if tlv.tag in (0x24, 0xA0):
        return b"".join(_octets(c) for c in tlv.children())
    raise ValueError(f"expected OCTET STRING, got tag 0x{tlv.tag:02x}")


def _check_oaep_sha256(params: Optional[_Tlv]) -> None:
    # RSAES-OAEP-params defaults to SHA-1, so SHA-256 must be explicit for both
    # the hash ([0]) and MGF1 ([1]); the label ([2], pSpecified) must be empty.
    if params is None or params.tag != 0x30:
        raise ValueError("OAEP parameters missing (defaults would be SHA-1)")
    found = {c.tag: c for c in params.children()}
    if 0xA0 not in found or 0xA1 not in found:
        raise ValueError("OAEP parameters must set hash and MGF explicitly")
    hash_alg = _expect(found[0xA0].children()[0], 0x30, "OAEP hashAlgorithm")
    if hash_alg.children()[0].value != OID_SHA256:
        raise ValueError("OAEP hash is not SHA-256")
    mgf = _expect(found[0xA1].children()[0], 0x30, "OAEP maskGenAlgorithm").children()
    if mgf[0].value != OID_MGF1 or mgf[1].children()[0].value != OID_SHA256:
        raise ValueError("OAEP MGF is not MGF1-SHA-256")
    if 0xA2 in found:
        psource = found[0xA2].children()[0].children()
        if len(psource) > 1 and _octets(psource[1]) != b"":
            raise ValueError("OAEP label must be empty")


def unwrap_ciphertext_for_recipient(cms_der: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Decrypt KMS CiphertextForRecipient: CMS EnvelopedData, RSA-OAEP-256 + AES-256-CBC."""
    try:
        content_info, end = _read_tlv(cms_der, 0)
        _expect(content_info, 0x30, "ContentInfo")
        ci = content_info.children()
        if _expect(ci[0], 0x06, "contentType").value != OID_ENVELOPED_DATA:
            raise ValueError("not CMS EnvelopedData")
        env = _expect(_expect(ci[1], 0xA0, "content").children()[0], 0x30, "EnvelopedData").children()

        idx = 1  # skip version
        if env[idx].tag == 0xA0:  # originatorInfo
            idx += 1
        recipients = _expect(env[idx], 0x31, "recipientInfos").children()
        eci = _expect(env[idx + 1], 0x30, "EncryptedContentInfo").children()

        if len(recipients) != 1 or recipients[0].tag != 0x30:
            raise ValueError("expected exactly one KeyTransRecipientInfo")
        ktri = recipients[0].children()
        key_alg = _expect(ktri[2], 0x30, "keyEncryptionAlgorithm").children()
        if key_alg[0].value != OID_RSAES_OAEP:
            raise ValueError("recipient key encryption is not RSAES-OAEP")
        _check_oaep_sha256(key_alg[1] if len(key_alg) > 1 else None)
        encrypted_key = _expect(ktri[3], 0x04, "encryptedKey").value

        content_alg = _expect(eci[1], 0x30, "contentEncryptionAlgorithm").children()
        if content_alg[0].value != OID_AES256_CBC:
            raise ValueError("content encryption is not AES-256-CBC")
        iv = _expect(content_alg[1], 0x04, "AES IV").value
        if len(iv) != 16:
            raise ValueError("AES-CBC IV must be 16 bytes")
        if len(eci) < 3:
            raise ValueError("EnvelopedData has no encryptedContent")
        ciphertext = _octets(eci[2])
        if not ciphertext or len(ciphertext) % 16:
            raise ValueError("bad AES-CBC ciphertext length")
    except IndexError as e:
        raise ValueError("malformed CMS EnvelopedData") from e

    cek = private_key.decrypt(
        encrypted_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    if len(cek) != 32:
        raise ValueError("content-encryption key is not 32 bytes")
    decryptor = Cipher(algorithms.AES(cek), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# ============================================================ public helper

class AttestedRecipient:
    """Context manager: ephemeral key pair + attestation document for KMS Recipient.

        with AttestedRecipient() as r:
            resp = kms.decrypt(CiphertextBlob=blob, KeyId=key_arn, Recipient=r.kms_recipient)
            plaintext = r.decrypt(resp["CiphertextForRecipient"])

    The private key never leaves process memory and is dropped on exit.
    """

    def __init__(self, attest: Callable[[bytes], bytes] = lambda pk: nsm_attest(pk), key_size: int = 4096):
        self._attest = attest
        self._key_size = key_size
        self._private_key: Optional[rsa.RSAPrivateKey] = None
        self.document: Optional[bytes] = None

    def __enter__(self) -> "AttestedRecipient":
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=self._key_size)
        public_der = self._private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.document = self._attest(public_der)
        return self

    def __exit__(self, *exc: Any) -> None:
        self._private_key = None
        self.document = None

    @property
    def kms_recipient(self) -> dict[str, Any]:
        if self.document is None:
            raise RuntimeError("use AttestedRecipient as a context manager")
        return {"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": self.document}

    def decrypt(self, ciphertext_for_recipient: bytes) -> bytes:
        if self._private_key is None:
            raise RuntimeError("recipient key already discarded")
        return unwrap_ciphertext_for_recipient(ciphertext_for_recipient, self._private_key)
