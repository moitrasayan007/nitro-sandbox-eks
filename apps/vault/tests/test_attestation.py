"""Offline tests for the CBOR, attestation-document and CMS code.

Run: python3 -m unittest discover -s apps/vault/tests -p "test_*.py"
(needs only `cryptography`; no NSM device or AWS access).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography.hazmat.primitives import hashes, padding as sym_padding  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

import attestation as att  # noqa: E402


def der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + content


def seq(*parts: bytes) -> bytes:
    return der(0x30, b"".join(parts))


def oid(content: bytes) -> bytes:
    return der(0x06, content)


def build_envelope(plaintext: bytes, public_key, *, label_param: bool = False, mgf_hash=att.OID_SHA256,
                   content_constructed: bool = False) -> bytes:
    """Build CMS EnvelopedData the way KMS shapes CiphertextForRecipient."""
    cek, iv = os.urandom(32), os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(cek), modes.CBC(iv)).encryptor()
    ciphertext = enc.update(padded) + enc.finalize()
    encrypted_key = public_key.encrypt(
        cek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    sha256_alg = seq(oid(att.OID_SHA256), b"\x05\x00")
    oaep_params = [der(0xA0, sha256_alg), der(0xA1, seq(oid(att.OID_MGF1), seq(oid(mgf_hash), b"\x05\x00")))]
    if label_param:
        oaep_params.append(der(0xA2, seq(oid(bytes.fromhex("2a864886f70d010109")), der(0x04, b""))))
    ktri = seq(
        der(0x02, b"\x02"),                              # version 2 (subjectKeyIdentifier rid)
        der(0x80, b"\x01" * 20),                         # rid [0] SubjectKeyIdentifier
        seq(oid(att.OID_RSAES_OAEP), seq(*oaep_params)),
        der(0x04, encrypted_key),
    )
    if content_constructed:
        half = len(ciphertext) // 2 // 16 * 16
        content = der(0xA0, der(0x04, ciphertext[:half]) + der(0x04, ciphertext[half:]))
    else:
        content = der(0x80, ciphertext)
    eci = seq(
        oid(bytes.fromhex("2a864886f70d010701")),       # id-data
        seq(oid(att.OID_AES256_CBC), der(0x04, iv)),
        content,
    )
    enveloped = seq(der(0x02, b"\x02"), der(0x31, ktri), eci)
    return seq(oid(att.OID_ENVELOPED_DATA), der(0xA0, enveloped))


class CborTests(unittest.TestCase):
    def test_roundtrip_nsm_request(self):
        req = {"Attestation": {"user_data": None, "nonce": None, "public_key": b"\x01" * 600}}
        self.assertEqual(att.cbor_loads(att.cbor_dumps(req)), req)

    def test_negative_ints_and_lists(self):
        obj = {1: -7, "a": [0, 23, 24, 255, 256, 65536, 2**33], "t": True, "f": False}
        self.assertEqual(att.cbor_loads(att.cbor_dumps(obj)), obj)

    def test_indefinite_and_tagged(self):
        # tag 18 (COSE_Sign1) wrapping an indefinite array: [h'01', {_ "x": 1}]
        data = bytes([0xD2, 0x9F, 0x41, 0x01, 0xBF, 0x61, ord("x"), 0x01, 0xFF, 0xFF])
        self.assertEqual(att.cbor_loads(data), [b"\x01", {"x": 1}])

    def test_rejects_trailing_bytes(self):
        with self.assertRaises(att.CborError):
            att.cbor_loads(b"\x01\x02")


class AttestationDocTests(unittest.TestCase):
    def test_parse_cose_sign1(self):
        payload = att.cbor_dumps({
            "module_id": "i-0abc-sandbox", "digest": "SHA384", "timestamp": 1764800000000,
            "pcrs": {8: b"\x08" * 48, 17: b"\x11" * 48, 0: b"\x00" * 48},
        })
        doc = b"\xd2" + att.cbor_dumps([b"\xa1\x01\x38\x22", {}, payload, b"sig"])
        s = att.parse_attestation_document(doc)
        self.assertEqual(s.module_id, "i-0abc-sandbox")
        self.assertEqual(s.pcrs[17], "11" * 48)
        self.assertEqual(len(s.pcrs[8]), 96)


class CmsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_unwrap(self):
        secret = os.urandom(32)
        env = build_envelope(secret, self.key.public_key())
        self.assertEqual(att.unwrap_ciphertext_for_recipient(env, self.key), secret)

    def test_unwrap_with_explicit_empty_label_and_constructed_content(self):
        secret = b"x" * 100
        env = build_envelope(secret, self.key.public_key(), label_param=True, content_constructed=True)
        self.assertEqual(att.unwrap_ciphertext_for_recipient(env, self.key), secret)

    def test_rejects_sha1_mgf(self):
        sha1 = bytes.fromhex("2b0e03021a")
        env = build_envelope(b"s", self.key.public_key(), mgf_hash=sha1)
        with self.assertRaisesRegex(ValueError, "MGF1"):
            att.unwrap_ciphertext_for_recipient(env, self.key)

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            att.unwrap_ciphertext_for_recipient(b"\x30\x03\x02\x01\x00", self.key)

    def test_attested_recipient_flow(self):
        seen = {}

        def fake_nsm(public_der: bytes) -> bytes:
            seen["pk"] = public_der
            return b"attestation-doc"

        from cryptography.hazmat.primitives import serialization
        with att.AttestedRecipient(attest=fake_nsm, key_size=2048) as r:
            self.assertEqual(r.kms_recipient["KeyEncryptionAlgorithm"], "RSAES_OAEP_SHA_256")
            self.assertEqual(r.kms_recipient["AttestationDocument"], b"attestation-doc")
            pub = serialization.load_der_public_key(seen["pk"])
            self.assertEqual(r.decrypt(build_envelope(b"hello", pub)), b"hello")
        with self.assertRaises(RuntimeError):
            r.decrypt(b"")


if __name__ == "__main__":
    unittest.main()
