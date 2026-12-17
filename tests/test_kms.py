"""Phase 4: key providers (bring your own KMS). Every provider is tested
against a local fake that follows the real request and response shapes. None
of these tests talks to a real cloud KMS or HSM; see the README."""

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from huddlekey import kms
from huddlekey.core import Huddlekey
from huddlekey.hufu import ShareError
from huddlekey.keyring import KeyringError, kdk_aad
from huddlekey.kms import KeyProviderError

from .fakes import FakeAwsKms, FakeAzureCrypto, FakePkcs11, TransitServer

ROOT = Path(__file__).resolve().parent.parent
AAD = kdk_aad("kms", "0011223344556677")


def _providers(srv: TransitServer):
    yield "aws-kms", kms.AwsKmsProvider("alias/huddlekey", client=FakeAwsKms())
    yield "azure-kv", kms.AzureKeyVaultProvider("https://huddlekey-test.vault.azure.net/keys/huddlekey-kdk",
                                                client=FakeAzureCrypto())
    yield "vault-transit", kms.VaultTransitProvider(srv.addr, "huddlekey-kdk", token=srv.token)
    yield "pkcs11", kms.Pkcs11Provider("/usr/lib/softhsm/libsofthsm2.so", "huddlekey", "huddlekey-kdk",
                                       module=FakePkcs11())


class Envelope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = TransitServer()

    @classmethod
    def tearDownClass(cls):
        cls.srv.close()

    def setUp(self):
        p = mock.patch.dict(os.environ, {"HUDDLEKEY_PKCS11_PIN": "1234"})
        p.start()
        self.addCleanup(p.stop)

    def test_round_trip_and_binding_for_every_provider(self):
        secret = os.urandom(32)
        for name, prov in _providers(self.srv):
            with self.subTest(provider=name):
                blob = prov.wrap(secret, AAD)
                self.assertNotIn(base64.b64encode(secret).decode(), json.dumps(blob))
                self.assertEqual(bytes(prov.unwrap(blob, AAD)), secret)
                # bound to its slot: another AAD (slot or set id) fails
                with self.assertRaises(KeyProviderError):
                    prov.unwrap(blob, kdk_aad("kms", "ffffffffffffffff"))
                # a flipped bit in the local ciphertext fails, with the same message
                raw = base64.b64decode(blob["ct"])
                bad = dict(blob, ct=base64.b64encode(bytes([raw[0] ^ 1]) + raw[1:]).decode())
                with self.assertRaisesRegex(KeyProviderError, "does not open"):
                    prov.unwrap(bad, AAD)
                # a wrap made by another provider is refused before any call
                with self.assertRaisesRegex(KeyProviderError, "provider"):
                    prov.unwrap(dict(blob, provider="other"), AAD)

    def test_aws_request_shapes(self):
        fake = FakeAwsKms()
        prov = kms.AwsKmsProvider("alias/huddlekey", client=fake)
        blob = prov.wrap(b"k" * 32, AAD)
        op, kw = fake.calls[0]
        self.assertEqual(op, "Encrypt")
        self.assertEqual(kw["KeyId"], "alias/huddlekey")
        self.assertEqual(len(kw["Plaintext"]), 32)
        self.assertEqual(set(kw["EncryptionContext"]), {"bulla", "aad_sha256"})
        self.assertTrue(all(isinstance(v, str) for v in kw["EncryptionContext"].values()))
        prov.unwrap(blob, AAD)
        op, kw = fake.calls[1]
        self.assertEqual(op, "Decrypt")
        # decrypt pins the key ARN that encrypted it
        self.assertEqual(kw["KeyId"], fake.arn)
        fake.deny_decrypt = True
        with self.assertRaisesRegex(KeyProviderError, "AccessDeniedException"):
            prov.unwrap(blob, AAD)

    def test_aws_with_botocore_stubber_if_installed(self):
        try:
            import boto3
            from botocore.stub import ANY, Stubber
        except ImportError:
            self.skipTest("boto3 not installed (optional extra); the fake covers the call shape")
        client = boto3.client("kms", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
        prov = kms.AwsKmsProvider("alias/huddlekey", client=client)
        with Stubber(client) as st:
            # Stubber checks every parameter against the real KMS service model.
            st.add_response("encrypt", {"CiphertextBlob": b"c" * 64, "KeyId": "arn:aws:kms:us-east-1:1:key/k",
                                        "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
                            {"KeyId": "alias/huddlekey", "Plaintext": ANY, "EncryptionContext": ANY})
            w = prov.wrap_key(b"p" * 32, {"bulla": "kdk/v1", "aad_sha256": "00"})
            st.add_response("decrypt", {"Plaintext": b"p" * 32, "KeyId": "arn:aws:kms:us-east-1:1:key/k"},
                            {"CiphertextBlob": b"c" * 64, "KeyId": "arn:aws:kms:us-east-1:1:key/k",
                             "EncryptionContext": {"bulla": "kdk/v1", "aad_sha256": "00"}})
            self.assertEqual(prov.unwrap_key(w, {"bulla": "kdk/v1", "aad_sha256": "00"}), b"p" * 32)
            st.assert_no_pending_responses()

    def test_sdk_call_surfaces_if_installed(self):
        """When the optional SDKs are present, check that the names and keyword
        arguments Huddlekey calls exist with those exact spellings."""
        import inspect
        checked = 0
        try:
            from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
            self.assertEqual(KeyWrapAlgorithm("RSA-OAEP-256"), KeyWrapAlgorithm.rsa_oaep_256)
            self.assertEqual(list(inspect.signature(CryptographyClient.wrap_key).parameters)[1:3],
                             ["algorithm", "key"])
            self.assertEqual(list(inspect.signature(CryptographyClient.unwrap_key).parameters)[1:3],
                             ["algorithm", "encrypted_key"])
            checked += 1
        except ImportError:
            pass
        try:
            import pkcs11
            self.assertTrue(all(hasattr(pkcs11, n) for n in ("lib", "Token", "Session")))
            _ = (pkcs11.Mechanism.AES_CBC_PAD, pkcs11.ObjectClass.SECRET_KEY, pkcs11.KeyType.AES)
            self.assertTrue({"object_class", "key_type", "label"} <= set(inspect.signature(pkcs11.Session.get_key).parameters))
            self.assertIn("user_pin", inspect.signature(pkcs11.Token.open).parameters)
            checked += 1
        except ImportError:
            pass
        if not checked:
            self.skipTest("azure-keyvault-keys and python-pkcs11 not installed (optional extras)")

    def test_azure_uses_versioned_kid_and_refuses_other_vaults(self):
        fake = FakeAzureCrypto()
        prov = kms.AzureKeyVaultProvider("https://huddlekey-test.vault.azure.net/keys/huddlekey-kdk", client=fake)
        blob = prov.wrap(b"s" * 32, AAD)
        self.assertEqual(blob["wrapped"]["kid"], fake.kid)            # versioned id stored
        self.assertEqual(fake.calls, [("wrapKey", "RSA-OAEP-256")])
        prov.unwrap(blob, AAD)
        blob["wrapped"]["kid"] = "https://evil.vault.azure.net/keys/huddlekey-kdk/1"
        with self.assertRaisesRegex(KeyProviderError, "different vault"):
            prov.unwrap(blob, AAD)
        with self.assertRaises(KeyProviderError):
            kms.AzureKeyVaultProvider("http://huddlekey-test.vault.azure.net/keys/k")

    def test_transit_request_shape_and_errors(self):
        n = len(self.srv.requests)
        prov = kms.VaultTransitProvider(self.srv.addr, "huddlekey-kdk", token=self.srv.token, namespace="team-a")
        blob = prov.wrap(b"t" * 32, AAD)
        enc, = self.srv.requests[n:n + 1]
        self.assertEqual(enc["path"], "/v1/transit/encrypt/huddlekey-kdk")
        self.assertEqual(enc["headers"]["X-Vault-Token"], self.srv.token)
        self.assertEqual(enc["headers"]["X-Vault-Namespace"], "team-a")
        self.assertEqual(set(enc["body"]), {"plaintext"})
        self.assertTrue(blob["wrapped"]["ciphertext"].startswith("vault:v1:"))
        prov.unwrap(blob, AAD)
        self.assertEqual(self.srv.requests[-1]["path"], "/v1/transit/decrypt/huddlekey-kdk")
        bad = kms.VaultTransitProvider(self.srv.addr, "huddlekey-kdk", token="wrong")
        with self.assertRaisesRegex(KeyProviderError, "403 permission denied"):
            bad.wrap(b"t" * 32, AAD)
        with self.assertRaisesRegex(KeyProviderError, "400"):
            kms.VaultTransitProvider(self.srv.addr, "no-such-key", token=self.srv.token).wrap(b"t" * 32, AAD)
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(KeyProviderError, "no token"):
                kms.VaultTransitProvider(self.srv.addr, "huddlekey-kdk").wrap(b"t" * 32, AAD)

    def test_transit_refuses_plain_http_off_loopback(self):
        with self.assertRaisesRegex(KeyProviderError, "loopback"):
            kms.VaultTransitProvider("http://bao.internal:8200", "k")
        kms.VaultTransitProvider("https://bao.internal:8200", "k")
        for bad in ("../sys", "k?x=1"):
            with self.assertRaises(KeyProviderError):
                kms.VaultTransitProvider("https://bao.internal:8200", bad)

    def test_pkcs11_call_chain_and_pin(self):
        fake = FakePkcs11()
        prov = kms.Pkcs11Provider("/usr/lib/softhsm/libsofthsm2.so", "huddlekey", "huddlekey-kdk", module=fake)
        blob = prov.wrap(b"h" * 32, AAD)
        self.assertEqual(blob["wrapped"]["mechanism"], "CKM_AES_CBC_PAD")
        self.assertIn("get_key CKO_SECRET_KEY CKK_AES huddlekey-kdk", fake.calls)
        prov.unwrap(blob, AAD)
        with mock.patch.dict(os.environ, {"HUDDLEKEY_PKCS11_PIN": "0000"}):
            with self.assertRaisesRegex(KeyProviderError, "PinIncorrect"):
                prov.unwrap(blob, AAD)
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(KeyProviderError, "no user PIN"):
                prov.unwrap(blob, AAD)

    @unittest.skipUnless(os.environ.get("HUDDLEKEY_TEST_PKCS11_LIB"),
                         "live PKCS#11 test: set HUDDLEKEY_TEST_PKCS11_LIB, HUDDLEKEY_TEST_PKCS11_TOKEN, "
                         "HUDDLEKEY_TEST_PKCS11_KEY and HUDDLEKEY_PKCS11_PIN (SoftHSM2 was not installable offline here)")
    def test_pkcs11_live_softhsm(self):
        prov = kms.Pkcs11Provider(os.environ["HUDDLEKEY_TEST_PKCS11_LIB"], os.environ["HUDDLEKEY_TEST_PKCS11_TOKEN"],
                                  os.environ.get("HUDDLEKEY_TEST_PKCS11_KEY", "huddlekey-kdk"))
        secret = os.urandom(32)
        self.assertEqual(bytes(prov.unwrap(prov.wrap(secret, AAD), AAD)), secret)

    def test_options_and_missing_sdk(self):
        with self.assertRaisesRegex(KeyProviderError, "unknown key provider"):
            kms.from_options("gcp-kms", "k")
        with self.assertRaisesRegex(KeyProviderError, "--kms-key"):
            kms.from_options("aws-kms", None)
        with self.assertRaisesRegex(KeyProviderError, "--kms-addr"):
            kms.from_options("vault-transit", "k")
        with self.assertRaisesRegex(KeyProviderError, "--pkcs11-lib"):
            kms.from_options("pkcs11", "k")
        with mock.patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaisesRegex(KeyProviderError, "requirements-kms.txt"):
                kms.from_options("aws-kms", "alias/huddlekey").wrap(b"x" * 32, AAD)

    def test_core_install_does_not_import_cloud_sdks(self):
        code = ("import sys, huddlekey.cli, huddlekey.kms, huddlekey.gateway; "
                "print(sorted(m for m in ('boto3','botocore','azure','pkcs11') if m in sys.modules))")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(r.stdout.strip(), "[]", r.stderr)


class Custody(unittest.TestCase):
    """The providers plugged into HUFU custody (auto and dual), on a real home."""

    def setUp(self):
        self.srv = TransitServer()
        self.addCleanup(self.srv.close)
        self._tmp = tempfile.TemporaryDirectory(prefix="huddlekey-kms-", ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name)
        self.prov = kms.VaultTransitProvider(self.srv.addr, "huddlekey-kdk", token=self.srv.token)

    def test_auto_unseal_round_trip_and_logged(self):
        b, res = Huddlekey.init(self.home, durable=False, provider=self.prov, provider_mode="auto")
        tok, _ = b.tokenize("4111111111111111", "acme", cls="pan")
        kek = bytes(b.keyring.kek(1))
        b.seal()
        b = Huddlekey.open(self.home, [], durable=False, provider=self.prov)
        self.assertEqual(b.keyring.mode, "kms")
        self.assertEqual(b.detokenize(tok, "acme")[0], "4111111111111111")
        ents = b.ledger.entries()
        self.assertEqual(ents[0]["key_provider"]["mode"], "auto")
        unseal = [e for e in ents if e["op"] == "unseal"][-1]
        self.assertEqual((unseal["via"], unseal["custodians"]), ("kms-auto", []))
        self.assertTrue(b.ledger.verify().ok)
        b.seal()
        # shares still work, and nothing key-shaped is on disk
        b = Huddlekey.open(self.home, res.custody_shares[:3], durable=False)
        b.close()
        for f in self.home.rglob("*"):
            if f.is_file():
                data = f.read_bytes()
                for form in (kek, base64.b64encode(kek), kek.hex().encode()):
                    self.assertNotIn(form, data, f.name)

    def test_auto_unseal_failure_is_queued_and_logged_later(self):
        b, res = Huddlekey.init(self.home, durable=False, provider=self.prov, provider_mode="auto")
        b.seal()
        bad = kms.VaultTransitProvider(self.srv.addr, "huddlekey-kdk", token="stolen-but-revoked")
        with self.assertRaises(ShareError):
            Huddlekey.open(self.home, [], durable=False, provider=bad)
        b = Huddlekey.open(self.home, res.custody_shares[:3], durable=False)
        failed = [e for e in b.ledger.entries() if e["op"] == "unseal-failed"]
        self.assertEqual(len(failed), 1)
        self.assertIn("provider", failed[0]["attempt"])
        b.close()

    def test_dual_mode_needs_shares_and_provider(self):
        b, res = Huddlekey.init(self.home, durable=False, provider=self.prov, provider_mode="dual")
        b.seal()
        shares = res.custody_shares[:3]
        with self.assertRaisesRegex(KeyringError, "dual mode"):
            Huddlekey.open(self.home, shares, durable=False)
        with self.assertRaisesRegex(ShareError, "no kms wrap"):
            Huddlekey.open(self.home, [], durable=False, provider=self.prov)
        b = Huddlekey.open(self.home, shares, durable=False, provider=self.prov)
        self.assertEqual([e for e in b.ledger.entries() if e["op"] == "unseal"][-1]["via"], "kms-dual")
        b.seal()
        # provider gone (account lost, HSM dead): break-glass still opens the data
        b = Huddlekey.open(self.home, res.recovery_shares[:4], durable=False, breakglass=True, reason="kms outage")
        self.assertEqual(b.keyring.mode, "breakglass")
        b.close()
        # a wrong provider key with the right shares fails
        other = TransitServer(token=self.srv.token)
        self.addCleanup(other.close)
        with self.assertRaises(KeyringError):
            Huddlekey.open(self.home, shares, durable=False,
                       provider=kms.VaultTransitProvider(other.addr, "huddlekey-kdk", token=other.token))

    def test_enroll_auto_later_once_and_round_trip_checked(self):
        b, res = Huddlekey.init(self.home, durable=False)
        gen = b.keyring.generation

        class EncryptOnly(kms.VaultTransitProvider):
            def unwrap_key(self, wrapped, context):
                return b"\x00" * 32          # a key policy that allows Encrypt but not a real Decrypt

        with self.assertRaises(KeyProviderError):
            b.enroll_provider(EncryptOnly(self.srv.addr, "huddlekey-kdk", token=self.srv.token))
        self.assertEqual(b.keyring.generation, gen)       # nothing saved
        info = b.enroll_provider(self.prov)
        self.assertEqual(info["provider"], "vault-transit")
        with self.assertRaisesRegex(ValueError, "already enrolled"):
            b.enroll_provider(self.prov)
        self.assertEqual(b.ledger.entries()[-1]["op"], "key-provider")
        b.seal()
        Huddlekey.open(self.home, [], durable=False, provider=self.prov).close()

    def test_provider_and_mode_go_together(self):
        with self.assertRaises(ValueError):
            Huddlekey.init(self.home, durable=False, provider=self.prov)
        with self.assertRaises(ValueError):
            Huddlekey.init(self.home / "x", durable=False, provider_mode="auto")

    def test_cli_init_auto_then_unseal_without_shares(self):
        env = dict(os.environ, VAULT_TOKEN=self.srv.token, HUDDLEKEY_HOME=str(self.home / "cli"))
        kflags = ["--kms", "vault-transit", "--kms-key", "huddlekey-kdk", "--kms-addr", self.srv.addr]

        def run(*args):
            return subprocess.run([sys.executable, "-m", "huddlekey", *args], capture_output=True, text=True,
                                  cwd=ROOT, env=env, timeout=120)

        r = run(*kflags, "init", "--kms-mode", "auto")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["key_provider"]["provider"], "vault-transit")
        r = run(*kflags, "tokenize", "4111111111111111", "--tenant", "acme", "--class", "pan")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run("status")
        self.assertEqual(json.loads(r.stdout)["key_providers"]["auto"]["provider"], "vault-transit")
        r = run("tokenize", "4111111111111111")            # no shares, no provider
        self.assertEqual(r.returncode, 2)
        r = run("--kms", "vault-transit", "--kms-key", "huddlekey-kdk", "--kms-addr", "http://10.0.0.5:8200",
                "tokenize", "x")
        self.assertEqual(r.returncode, 2)
        self.assertIn("loopback", r.stderr)


if __name__ == "__main__":
    unittest.main()
