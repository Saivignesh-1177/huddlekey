"""Phase 4 ops: metrics, health and readiness, a concurrent gateway, and the
container and Kubernetes files (checked as text; no image is built and no
cluster is used here)."""

import json
import re
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from huddlekey.gateway import Gateway, make_server, sign_http
from huddlekey.metrics import Metrics

from .test_firewall import Base

ROOT = Path(__file__).resolve().parent.parent


class MetricsFormat(unittest.TestCase):
    def test_prometheus_text(self):
        m = Metrics()
        m.inc("huddlekey_policy_decisions_total", "deny", 'R"1\n')
        m.observe("huddlekey_op_seconds", 0.003, "tokenize")
        m.observe("huddlekey_op_seconds", 0.2, "tokenize")
        m.gauge("huddlekey_sealed", "sealed", lambda: 0)
        out = m.render()
        self.assertIn('huddlekey_policy_decisions_total{effect="deny",rule="R\\"1\\n"} 1', out)
        self.assertIn('huddlekey_op_seconds_bucket{op="tokenize",le="0.005"} 1', out)
        self.assertIn('huddlekey_op_seconds_bucket{op="tokenize",le="+Inf"} 2', out)
        self.assertIn('huddlekey_op_seconds_count{op="tokenize"} 2', out)
        self.assertIn("# TYPE huddlekey_op_seconds histogram", out)
        self.assertIn("huddlekey_sealed 0", out)
        # every sample line is name{labels} value
        for line in out.splitlines():
            if not line.startswith("#"):
                self.assertRegex(line, r'^[a-z_]+(\{[^}]*\})? [-+0-9.eInfa]+$')


class Service(Base):
    def setUp(self):
        super().setUp()
        self.srv = make_server(Gateway(self.fw), "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.url + path, timeout=30) as r:
                return r.status, r.headers.get("Content-Type"), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type"), e.read().decode()

    def post(self, caller, path, obj, purpose, detok=False):
        data = json.dumps(obj).encode()
        h = sign_http(caller, self.keys[caller], "POST", path, data, purpose, detok)
        req = urllib.request.Request(self.url + path, data=data, headers=h, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_health_ready_metrics(self):
        self.assertEqual(self.get("/healthz")[0], 200)
        code, _, body = self.get("/readyz")
        self.assertEqual(code, 200, body)
        self.assertTrue(all(json.loads(body)["checks"].values()))
        code, _ = self.post("support-1", "/v1/redact", {"text": "card 4111 1111 1111 1111"}, "support-chat")
        self.assertEqual(code, 200)
        body = {"messages": [{"role": "system", "content": "Customer C-9 paid with card 4111111111111111."},
                             {"role": "user", "content": "Which card did customer C-9 pay with?"}]}
        self.assertEqual(self.post("analyst-1", "/v1/chat/completions", body, "summary", True)[0], 200)
        code, ctype, text = self.get("/metrics")
        self.assertEqual(code, 200)
        self.assertTrue(ctype.startswith("text/plain"))
        self.assertIn('huddlekey_http_requests_total{path="/v1/redact",code="200"} 1', text)
        self.assertRegex(text, r'huddlekey_policy_decisions_total\{effect="deny",rule="DEFAULT-deny"\} [1-9]')
        self.assertRegex(text, r'huddlekey_ledger_batch_entries_count [1-9]')
        self.assertIn("huddlekey_sealed 0", text)
        # no values or tokens in the metrics
        self.assertNotIn("4111", text)
        self.assertNotIn("tok_", text)

    def test_not_ready_when_sealed(self):
        self.b.keyring.wipe()
        code, _, body = self.get("/readyz")
        self.assertEqual(code, 503)
        self.assertFalse(json.loads(body)["checks"]["unsealed"])
        self.assertEqual(self.get("/healthz")[0], 200)           # alive, just not ready
        code, out = self.post("support-1", "/v1/redact", {"text": "x"}, "support-chat")
        self.assertEqual(code, 503)

    def test_concurrent_requests(self):
        results = []
        lock = threading.Lock()

        def one(i):
            code, out = self.post("support-1", "/v1/redact",
                                  {"text": f"card 4111 1111 1111 1111, mail u{i}@example.com"}, "support-chat")
            with lock:
                results.append((code, out))

        ts = [threading.Thread(target=one, args=(i,)) for i in range(16)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual([c for c, _ in results], [200] * 16)
        cards = {o["text"].split(",")[0] for _, o in results}
        self.assertEqual(len(cards), 1)                     # one card, one token, even under concurrency
        self.assertTrue(self.b.ledger.verify().ok)


class DeployFiles(unittest.TestCase):
    def test_dockerfile(self):
        d = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(d, r"(?m)^FROM python:[\w.-]+@sha256:[0-9a-f]{64}$")
        self.assertRegex(d, r"(?m)^USER 10001:10001$")
        self.assertNotRegex(d, r"(?m)^USER (root|0)\b")
        self.assertIn('ENTRYPOINT ["python", "-m", "huddlekey"]', d)
        self.assertIn('"serve"', d)
        ign = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for secret in ("*.share", "*.key", "keyring.sealed", ".huddlekey"):
            self.assertIn(secret, ign)

    def test_kubernetes_manifest(self):
        text = (ROOT / "deploy" / "kubernetes" / "huddlekey.yaml").read_text(encoding="utf-8")
        for needle in ("pod-security.kubernetes.io/enforce: restricted", "runAsNonRoot: true",
                       "allowPrivilegeEscalation: false", "readOnlyRootFilesystem: true", 'drop: ["ALL"]',
                       "type: RuntimeDefault", "kind: NetworkPolicy", 'policyTypes: ["Ingress", "Egress"]',
                       "replicas: 1", "type: Recreate", "path: /readyz", "path: /healthz",
                       "automountServiceAccountToken: false"):
            self.assertIn(needle, text)
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed; text checks only")
        docs = [d for d in yaml.safe_load_all(text) if d]
        kinds = [d["kind"] for d in docs]
        self.assertEqual(kinds, ["Namespace", "ServiceAccount", "PersistentVolumeClaim", "Deployment", "Service",
                                 "NetworkPolicy"])
        dep = docs[3]["spec"]
        pod = dep["template"]["spec"]
        c = pod["containers"][0]
        self.assertEqual(pod["securityContext"]["runAsUser"], 10001)
        self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertTrue(all(e.get("value") is None or "token" not in e["name"].lower() for e in c["env"]))
        np = docs[5]["spec"]
        self.assertEqual({p["port"] for r in np["ingress"] for p in r["ports"]}, {8088})

    def test_fips_status_reports_and_does_not_claim(self):
        r = subprocess.run([sys.executable, "-m", "huddlekey", "fips-status"], capture_output=True, text=True,
                           cwd=ROOT, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertIsInstance(out["fips_enabled"], bool)
        self.assertIn("not FIPS validated", out["note"])
        self.assertTrue(re.match(r"OpenSSL \d", out["openssl"]))


if __name__ == "__main__":
    unittest.main()
