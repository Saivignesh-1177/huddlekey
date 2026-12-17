"""Phase 4: key providers, or "bring your own KMS".

The keyring body is encrypted under a keyring data key (KDK, see keyring.py).
Phase 2 wrapped the KDK only under Shamir-split root keys. A KeyProvider is
anything that can wrap and unwrap that KDK:

  local          the HUFU path: AES-256-GCM under a root key rebuilt from shares
  aws-kms        AWS KMS Encrypt / Decrypt with an encryption context (boto3)
  azure-kv       Azure Key Vault or Managed HSM wrapKey / unwrapKey (azure-keyvault-keys)
  vault-transit  OpenBao or HashiCorp Vault Transit encrypt / decrypt (plain HTTP via urllib)
  pkcs11         an AES key inside a PKCS#11 token: an HSM, or SoftHSM2 for testing (python-pkcs11)

Every non-local provider uses the same envelope, so the provider only ever sees
a random 32-byte key and never the KDK or the keyring:

  pdek = 32 random bytes
  ct   = AES-256-GCM(pdek, nonce, KDK, AAD = the keyring's wrap AAD)
  blob = {provider, key, wrapped: provider.wrap_key(pdek, context), nonce, ct}

The AAD binds the wrap to its slot (custody, recovery or kms) and set id, the
same way the Shamir wraps are bound. A provider that cannot carry context
(Azure RSA-OAEP, PKCS#11 CBC) is still bound, because the AAD check is ours.

Cloud SDKs are optional (requirements-kms.txt) and imported only when a
provider that needs one is built without an injected client. The core install
stays stdlib plus `cryptography`.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import strictjson
from .compat import getenv

ENVELOPE = "bulla-kms-envelope/1"
PROVIDERS = ("aws-kms", "azure-kv", "vault-transit", "pkcs11")


class KeyProviderError(Exception):
    """The provider refused, failed, or returned a key that does not open the wrap."""


def _b64(b: bytes) -> str:
    return base64.b64encode(bytes(b)).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def _need(module: str, extra: str):
    import importlib
    try:
        return importlib.import_module(module)
    except ImportError:
        raise KeyProviderError(f"{module} is not installed; install the optional extras with "
                               f"`pip install -r requirements-kms.txt` ({extra})") from None


class KeyProvider:
    """Wrap and unwrap a secret for one keyring slot. Subclasses implement
    `wrap_key` / `unwrap_key` for a 32-byte key; the envelope is shared."""

    name = "base"
    key = ""

    def ref(self) -> dict:
        """Non-secret description stored next to the wrap."""
        return {"provider": self.name, "key": self.key}

    def context(self, aad: bytes) -> dict[str, str]:
        return {"bulla": "kdk/v1", "aad_sha256": hashlib.sha256(aad).hexdigest()}

    def wrap_key(self, pdek: bytes, context: dict[str, str]) -> dict:
        raise NotImplementedError

    def unwrap_key(self, wrapped: dict, context: dict[str, str]) -> bytes:
        raise NotImplementedError

    def wrap(self, secret: bytes, aad: bytes) -> dict:
        pdek = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(pdek).encrypt(nonce, bytes(secret), aad)
        return {"format": ENVELOPE, **self.ref(), "wrapped": self.wrap_key(pdek, self.context(aad)),
                "nonce": _b64(nonce), "ct": _b64(ct)}

    def unwrap(self, blob: dict, aad: bytes) -> bytearray:
        if blob.get("format") != ENVELOPE or blob.get("provider") != self.name:
            raise KeyProviderError(f"wrap was made by provider {blob.get('provider')!r}, not {self.name!r}")
        if blob.get("key") != self.key:
            raise KeyProviderError(f"wrap names key {blob.get('key')!r}; this provider is configured for "
                                   f"{self.key!r}")
        pdek = self.unwrap_key(blob["wrapped"], self.context(aad))
        try:
            return bytearray(AESGCM(bytes(pdek)).decrypt(_unb64(blob["nonce"]), _unb64(blob["ct"]), aad))
        except (InvalidTag, ValueError):
            # Same message whatever went wrong inside, so the error is not an oracle.
            raise KeyProviderError(f"{self.name}: unwrapped key does not open this keyring slot") from None


class LocalProvider(KeyProvider):
    """The Phase 2 HUFU path: the root key rebuilt from Shamir shares. The wrap
    keeps its original format ({nonce, ct}) so existing keyrings open as before."""

    name = "local"

    def __init__(self, root_key: bytes):
        self._root = bytes(root_key)
        self.key = "shamir"

    def wrap(self, secret: bytes, aad: bytes) -> dict:
        nonce = secrets.token_bytes(12)
        return {"nonce": _b64(nonce), "ct": _b64(AESGCM(self._root).encrypt(nonce, bytes(secret), aad))}

    def unwrap(self, blob: dict, aad: bytes) -> bytearray:
        return bytearray(AESGCM(self._root).decrypt(_unb64(blob["nonce"]), _unb64(blob["ct"]), aad))


# --- AWS KMS --------------------------------------------------------------------------
class AwsKmsProvider(KeyProvider):
    """kms:Encrypt and kms:Decrypt on a symmetric key. The encryption context
    carries a hash of the slot AAD, so CloudTrail shows which slot was opened and
    a key policy can require it (kms:EncryptionContext:huddlekey)."""

    name = "aws-kms"

    def __init__(self, key_id: str, region: str | None = None, client=None):
        if not key_id:
            raise KeyProviderError("aws-kms needs a key id, alias or ARN")
        self.key = key_id
        self.region = region
        self._client = client

    @property
    def client(self):
        if self._client is None:
            boto3 = _need("boto3", "aws-kms")
            self._client = boto3.client("kms", region_name=self.region)
        return self._client

    @staticmethod
    def _err(exc: Exception) -> KeyProviderError:
        code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", type(exc).__name__)
        return KeyProviderError(f"aws-kms: {code}")

    def wrap_key(self, pdek: bytes, context: dict[str, str]) -> dict:
        try:
            r = self.client.encrypt(KeyId=self.key, Plaintext=bytes(pdek), EncryptionContext=context)
        except KeyProviderError:
            raise
        except Exception as exc:  # noqa: BLE001  (botocore raises ClientError and friends)
            raise self._err(exc) from None
        return {"ciphertext_blob": _b64(r["CiphertextBlob"]), "key_arn": r.get("KeyId"),
                "algorithm": r.get("EncryptionAlgorithm", "SYMMETRIC_DEFAULT")}

    def unwrap_key(self, wrapped: dict, context: dict[str, str]) -> bytes:
        try:
            # KeyId pins the key: a blob produced under another key is refused by KMS
            # instead of being decrypted with whatever key it names.
            r = self.client.decrypt(CiphertextBlob=_unb64(wrapped["ciphertext_blob"]),
                                    EncryptionContext=context, KeyId=wrapped.get("key_arn") or self.key)
        except KeyProviderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._err(exc) from None
        return r["Plaintext"]


# --- Azure Key Vault / Managed HSM ----------------------------------------------------------
class AzureKeyVaultProvider(KeyProvider):
    """wrapKey / unwrapKey. RSA-OAEP-256 for Key Vault keys, A256KW for Managed
    HSM AES keys. The versioned key id returned by wrapKey is stored, so unwrap
    still works after the key is rotated in Azure."""

    name = "azure-kv"

    def __init__(self, key_id: str, algorithm: str = "RSA-OAEP-256", credential=None, client=None):
        if not key_id.startswith("https://"):
            raise KeyProviderError("azure-kv needs a key URL: https://<vault>.vault.azure.net/keys/<name>[/<version>]")
        self.key = key_id
        self.algorithm = algorithm
        self._credential = credential
        self._injected = client
        self._clients: dict[str, object] = {}

    def _client(self, kid: str):
        if self._injected is not None:
            return self._injected
        c = self._clients.get(kid)
        if c is None:
            crypto = _need("azure.keyvault.keys.crypto", "azure-kv")
            if self._credential is None:
                ident = _need("azure.identity", "azure-kv")
                self._credential = ident.DefaultAzureCredential()
            c = crypto.CryptographyClient(kid, self._credential)
            self._clients[kid] = c
        return c

    def _alg(self):
        try:
            from azure.keyvault.keys.crypto import KeyWrapAlgorithm
            return KeyWrapAlgorithm(self.algorithm)
        except ImportError:
            return self.algorithm

    def wrap_key(self, pdek: bytes, context: dict[str, str]) -> dict:
        try:
            r = self._client(self.key).wrap_key(self._alg(), bytes(pdek))
        except KeyProviderError:
            raise
        except Exception as exc:  # noqa: BLE001  (azure.core HttpResponseError and friends)
            raise KeyProviderError(f"azure-kv: {type(exc).__name__}") from None
        return {"encrypted_key": _b64(r.encrypted_key), "kid": r.key_id or self.key,
                "algorithm": str(getattr(r.algorithm, "value", r.algorithm) or self.algorithm)}

    def unwrap_key(self, wrapped: dict, context: dict[str, str]) -> bytes:
        kid = wrapped.get("kid") or self.key
        if not kid.startswith(self.key.split("/keys/")[0] + "/keys/"):
            raise KeyProviderError("azure-kv: stored key id points at a different vault")
        try:
            r = self._client(kid).unwrap_key(self._alg(), _unb64(wrapped["encrypted_key"]))
        except KeyProviderError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise KeyProviderError(f"azure-kv: {type(exc).__name__}") from None
        return r.key


# --- OpenBao / HashiCorp Vault Transit ------------------------------------------------------
def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class VaultTransitProvider(KeyProvider):
    """POST /v1/<mount>/encrypt/<key> and /decrypt/<key>. Works against OpenBao
    and HashiCorp Vault, which share the Transit API. The token comes from an
    environment variable, never a file or the keyring. Plain http is refused
    except to a loopback address, because the token travels in a header."""

    name = "vault-transit"

    def __init__(self, addr: str, key_name: str, mount: str = "transit", token_env: str = "VAULT_TOKEN",
                 namespace: str | None = None, ca_file: str | None = None, timeout: float = 10.0,
                 token: str | None = None):
        u = urllib.parse.urlparse(addr)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise KeyProviderError(f"vault-transit address {addr!r} is not an http(s) URL")
        if u.scheme == "http" and not _loopback(u.hostname):
            raise KeyProviderError("vault-transit over plain http is allowed only to a loopback address")
        for part in (key_name, mount):
            if not part or any(c in part for c in "?#") or ".." in part:
                raise KeyProviderError(f"bad transit key or mount name {part!r}")
        self.addr = addr.rstrip("/")
        self.key = key_name
        self.mount = mount.strip("/")
        self.token_env = token_env
        self.namespace = namespace
        self.timeout = timeout
        self._token = token
        self._ctx = ssl.create_default_context(cafile=ca_file) if u.scheme == "https" else None

    def ref(self) -> dict:
        return {"provider": self.name, "key": self.key, "mount": self.mount}

    def _call(self, op: str, body: dict) -> dict:
        token = self._token or os.environ.get(self.token_env) or os.environ.get("BAO_TOKEN")
        if not token:
            raise KeyProviderError(f"vault-transit: no token (set {self.token_env} or BAO_TOKEN)")
        url = f"{self.addr}/v1/{self.mount}/{op}/{urllib.parse.quote(self.key, safe='')}"
        headers = {"X-Vault-Token": token, "Content-Type": "application/json"}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as r:  # noqa: S310
                d = strictjson.loads(r.read())
        except urllib.error.HTTPError as exc:
            try:
                errs = list(strictjson.loads(exc.read())["errors"])
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
                errs = []
            raise KeyProviderError(f"vault-transit {op}: HTTP {exc.code} {'; '.join(map(str, errs))[:200]}") from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            raise KeyProviderError(f"vault-transit {op}: {type(exc).__name__}") from None
        if not isinstance(d, dict) or not isinstance(d.get("data"), dict):
            raise KeyProviderError(f"vault-transit {op}: response has no data object")
        return d["data"]

    def wrap_key(self, pdek: bytes, context: dict[str, str]) -> dict:
        d = self._call("encrypt", {"plaintext": _b64(pdek)})
        if not isinstance(d.get("ciphertext"), str) or not d["ciphertext"].startswith("vault:v"):
            raise KeyProviderError("vault-transit encrypt: response has no vault:v ciphertext")
        return {"ciphertext": d["ciphertext"], "key_version": d.get("key_version")}

    def unwrap_key(self, wrapped: dict, context: dict[str, str]) -> bytes:
        d = self._call("decrypt", {"ciphertext": wrapped["ciphertext"]})
        try:
            return _unb64(d["plaintext"])
        except (KeyError, TypeError, ValueError):
            raise KeyProviderError("vault-transit decrypt: response has no base64 plaintext") from None


# --- PKCS#11 ------------------------------------------------------------------------------------
class Pkcs11Provider(KeyProvider):
    """An AES key that never leaves a PKCS#11 token. CKM_AES_CBC_PAD with a
    fresh IV; integrity comes from the GCM envelope around it, and every unwrap
    failure gives the same error, so CBC padding errors are not an oracle.
    The user PIN comes from an environment variable."""

    name = "pkcs11"

    def __init__(self, lib_path: str, token_label: str, key_label: str, pin_env: str = "HUDDLEKEY_PKCS11_PIN",
                 module=None):
        self.lib_path = lib_path
        self.token_label = token_label
        self.key = key_label
        self.pin_env = pin_env
        self._mod = module

    def ref(self) -> dict:
        return {"provider": self.name, "key": self.key, "token": self.token_label}

    def _p11(self):
        if self._mod is None:
            self._mod = _need("pkcs11", "pkcs11")
        return self._mod

    def _run(self, fn):
        p11 = self._p11()
        pin = getenv(self.pin_env)
        if not pin:
            raise KeyProviderError(f"pkcs11: no user PIN (set {self.pin_env})")
        try:
            token = p11.lib(self.lib_path).get_token(token_label=self.token_label)
            with token.open(user_pin=pin) as session:
                key = session.get_key(object_class=p11.ObjectClass.SECRET_KEY, key_type=p11.KeyType.AES,
                                      label=self.key)
                return fn(p11, key)
        except KeyProviderError:
            raise
        except Exception as exc:  # noqa: BLE001  (pkcs11 raises its own exception tree)
            raise KeyProviderError(f"pkcs11: {type(exc).__name__}") from None

    def wrap_key(self, pdek: bytes, context: dict[str, str]) -> dict:
        iv = secrets.token_bytes(16)
        ct = self._run(lambda p11, key: key.encrypt(bytes(pdek), mechanism=p11.Mechanism.AES_CBC_PAD,
                                                    mechanism_param=iv))
        return {"mechanism": "CKM_AES_CBC_PAD", "iv": _b64(iv), "ct": _b64(ct)}

    def unwrap_key(self, wrapped: dict, context: dict[str, str]) -> bytes:
        iv, ct = _unb64(wrapped["iv"]), _unb64(wrapped["ct"])
        return self._run(lambda p11, key: key.decrypt(ct, mechanism=p11.Mechanism.AES_CBC_PAD,
                                                      mechanism_param=iv))


# --- construction from CLI flags / environment ------------------------------------------------------
def from_options(kind: str, key: str | None, *, region: str | None = None, addr: str | None = None,
                 mount: str | None = None, namespace: str | None = None, algorithm: str | None = None,
                 pkcs11_lib: str | None = None, pkcs11_token: str | None = None) -> KeyProvider:
    """Build a provider from explicit settings. Endpoints come from the operator,
    never from keyring.sealed: a file an attacker can edit must not decide where
    a Vault token or cloud credential gets sent."""
    if kind not in PROVIDERS:
        raise KeyProviderError(f"unknown key provider {kind!r}; choose from {', '.join(PROVIDERS)}")
    if not key:
        raise KeyProviderError(f"{kind} needs --kms-key")
    if kind == "aws-kms":
        return AwsKmsProvider(key, region=region)
    if kind == "azure-kv":
        return AzureKeyVaultProvider(key, algorithm=algorithm or "RSA-OAEP-256")
    if kind == "vault-transit":
        if not addr:
            raise KeyProviderError("vault-transit needs --kms-addr (or VAULT_ADDR / BAO_ADDR)")
        return VaultTransitProvider(addr, key, mount=mount or "transit", namespace=namespace)
    if not (pkcs11_lib and pkcs11_token):
        raise KeyProviderError("pkcs11 needs --pkcs11-lib and --pkcs11-token")
    return Pkcs11Provider(pkcs11_lib, pkcs11_token, key)
