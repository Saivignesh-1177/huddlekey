"""Local stand-ins for the key services, shaped like the real request/response
formats. No network: the Vault Transit fake listens on 127.0.0.1 only.

  FakeAwsKms      boto3 KMS client: encrypt(KeyId, Plaintext, EncryptionContext),
                  decrypt(CiphertextBlob, EncryptionContext, KeyId); botocore-style
                  ClientError with response["Error"]["Code"]
  FakeAzureCrypto azure.keyvault.keys.crypto.CryptographyClient: wrap_key(alg, key)
                  -> WrapResult(key_id, algorithm, encrypted_key); unwrap_key(alg,
                  encrypted_key) -> UnwrapResult(key_id, algorithm, key)
  TransitServer   OpenBao / Vault Transit: POST /v1/<mount>/encrypt|decrypt/<key>,
                  X-Vault-Token, {"plaintext": b64} -> {"data": {"ciphertext": "vault:v1:..."}}
  FakePkcs11      the python-pkcs11 surface Huddlekey uses: lib(path).get_token(token_label=)
                  .open(user_pin=) -> session.get_key(object_class=, key_type=, label=)
                  -> key.encrypt/decrypt(data, mechanism=, mechanism_param=iv)
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from huddlekey.devtransit import TransitServer  # noqa: F401  (re-exported for the tests)


class FakeClientError(Exception):
    def __init__(self, code: str, op: str):
        super().__init__(f"An error occurred ({code}) when calling the {op} operation")
        self.response = {"Error": {"Code": code, "Message": code}}


class FakeAwsKms:
    """Symmetric KMS key. The encryption context is authenticated, as in KMS."""

    def __init__(self, key_arn: str = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
                 aliases: tuple = ("alias/huddlekey",)):
        self.arn = key_arn
        self.names = {key_arn, key_arn.rsplit("/", 1)[-1], *aliases}
        self._k = AESGCM.generate_key(256)
        self.calls: list[tuple[str, dict]] = []
        self.deny_decrypt = False

    def encrypt(self, **kw):
        self.calls.append(("Encrypt", kw))
        assert set(kw) <= {"KeyId", "Plaintext", "EncryptionContext", "GrantTokens", "EncryptionAlgorithm"}
        if kw["KeyId"] not in self.names:
            raise FakeClientError("NotFoundException", "Encrypt")
        if not isinstance(kw["Plaintext"], bytes) or not 1 <= len(kw["Plaintext"]) <= 4096:
            raise FakeClientError("ValidationException", "Encrypt")
        ctx = json.dumps(kw.get("EncryptionContext", {}), sort_keys=True).encode()
        n = secrets.token_bytes(12)
        return {"CiphertextBlob": n + AESGCM(self._k).encrypt(n, kw["Plaintext"], ctx), "KeyId": self.arn,
                "EncryptionAlgorithm": "SYMMETRIC_DEFAULT", "ResponseMetadata": {"HTTPStatusCode": 200}}

    def decrypt(self, **kw):
        self.calls.append(("Decrypt", kw))
        assert set(kw) <= {"CiphertextBlob", "EncryptionContext", "GrantTokens", "KeyId", "EncryptionAlgorithm"}
        if self.deny_decrypt:
            raise FakeClientError("AccessDeniedException", "Decrypt")
        if kw.get("KeyId") is not None and kw["KeyId"] not in self.names:
            raise FakeClientError("IncorrectKeyException", "Decrypt")
        ctx = json.dumps(kw.get("EncryptionContext", {}), sort_keys=True).encode()
        blob = kw["CiphertextBlob"]
        try:
            pt = AESGCM(self._k).decrypt(blob[:12], blob[12:], ctx)
        except (InvalidTag, ValueError):
            raise FakeClientError("InvalidCiphertextException", "Decrypt") from None
        return {"Plaintext": pt, "KeyId": self.arn, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}


@dataclass
class WrapResult:
    key_id: str
    algorithm: str
    encrypted_key: bytes


@dataclass
class UnwrapResult:
    key_id: str
    algorithm: str
    key: bytes


class FakeAzureCrypto:
    """RSA-OAEP-256 wrap with a real RSA key, like a Key Vault RSA key."""

    def __init__(self, kid: str = "https://huddlekey-test.vault.azure.net/keys/huddlekey-kdk/0123456789abcdef"):
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.kid = kid
        self._sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.calls: list[tuple[str, str]] = []

    def _pad(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding as ap
        return ap.OAEP(mgf=ap.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def wrap_key(self, algorithm, key: bytes) -> WrapResult:
        alg = getattr(algorithm, "value", algorithm)
        self.calls.append(("wrapKey", alg))
        if alg != "RSA-OAEP-256":
            raise ValueError("unsupported algorithm")
        return WrapResult(self.kid, alg, self._sk.public_key().encrypt(bytes(key), self._pad()))

    def unwrap_key(self, algorithm, encrypted_key: bytes) -> UnwrapResult:
        alg = getattr(algorithm, "value", algorithm)
        self.calls.append(("unwrapKey", alg))
        return UnwrapResult(self.kid, alg, self._sk.decrypt(encrypted_key, self._pad()))


class FakePkcs11:
    """Module-shaped fake for python-pkcs11: an AES key in a token, CBC_PAD."""

    class ObjectClass:
        SECRET_KEY = "CKO_SECRET_KEY"

    class KeyType:
        AES = "CKK_AES"

    class Mechanism:
        AES_CBC_PAD = "CKM_AES_CBC_PAD"

    class PinIncorrect(Exception):
        pass

    def __init__(self, token_label="huddlekey", pin="1234", key_label="huddlekey-kdk"):
        self.token_label, self.pin, self.key_label = token_label, pin, key_label
        self._k = secrets.token_bytes(32)
        self.calls: list[str] = []
        fake = self

        class Key:
            def encrypt(self, data, mechanism=None, mechanism_param=None):
                fake.calls.append(f"encrypt {mechanism}")
                assert mechanism == fake.Mechanism.AES_CBC_PAD and len(mechanism_param) == 16
                p = padding.PKCS7(128).padder()
                e = Cipher(algorithms.AES(fake._k), modes.CBC(mechanism_param)).encryptor()
                return e.update(p.update(data) + p.finalize()) + e.finalize()

            def decrypt(self, data, mechanism=None, mechanism_param=None):
                fake.calls.append(f"decrypt {mechanism}")
                d = Cipher(algorithms.AES(fake._k), modes.CBC(mechanism_param)).decryptor()
                u = padding.PKCS7(128).unpadder()
                return u.update(d.update(data) + d.finalize()) + u.finalize()

        class Session:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get_key(self, object_class=None, key_type=None, label=None):
                fake.calls.append(f"get_key {object_class} {key_type} {label}")
                if label != fake.key_label:
                    raise KeyError("NoSuchKey")
                return Key()

        class Token:
            def open(self, user_pin=None, rw=False):
                if user_pin != fake.pin:
                    raise fake.PinIncorrect()
                return Session()

        class Lib:
            def __init__(self, path):
                fake.calls.append(f"lib {path}")

            def get_token(self, token_label=None):
                if token_label != fake.token_label:
                    raise KeyError("NoSuchToken")
                return Token()

        self.lib = Lib
