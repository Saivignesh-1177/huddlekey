import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

POLICY = str(Path(__file__).resolve().parent.parent / "examples" / "policy.json")


def run(*args, home, shares=(), stdin=None):
    sh = [a for s in shares for a in ("--share", str(s))]
    return subprocess.run([sys.executable, "-m", "huddlekey", "--home", home, *sh, *args],
                          capture_output=True, text=True, timeout=180, input=stdin)


def init(home):
    r = run("init", home=home)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    return out["custodian_shares"][:3], out


class CLITests(unittest.TestCase):
    def test_tokenize_detokenize_verify(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sh, meta = init(d)
            self.assertEqual(run("caller-add", "support-1", "--role", "support", "--tenant", "acme",
                                 home=d, shares=sh).returncode, 0)
            self.assertEqual(run("policy-load", POLICY, home=d, shares=sh).returncode, 0)
            r = run("tokenize", "4111111111111111", "--tenant", "acme", "--class", "pan", home=d, shares=sh)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            r = run("detokenize", out["token"], "--tenant", "acme", "--caller", "support-1",
                    "--purpose", "refund", home=d, shares=sh)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(json.loads(r.stdout)["values"][out["token"]], "4111111111111111")
            # verify needs no shares: the public key is enough
            r = run("verify", "--receipt", json.dumps(out["receipt"]), "--pin", meta["ledger_key_fp"], home=d)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertTrue(json.loads(r.stdout)["receipt_ok"])
            r = run("detokenize", out["token"], "--tenant", "other", "--caller", "support-1",
                    "--purpose", "refund", home=d, shares=sh)
            self.assertEqual(r.returncode, 3)
            self.assertEqual(json.loads(r.stdout)["decision"]["rule"], "SYS-tenant")
            r = run("verify", "--pin", "0" * 32, home=d)
            self.assertEqual(r.returncode, 1)

    def test_too_few_shares_and_session(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sh, _ = init(d)
            r = run("tokenize", "4111111111111111", home=d, shares=sh[:2])
            self.assertEqual(r.returncode, 2)
            self.assertIn("QuorumError", r.stderr)
            r = run("tokenize", "4111111111111111", home=d)
            self.assertEqual(r.returncode, 2)
            r = run("unseal", home=d, shares=sh, stdin="tokenize 4111111111111111 --tenant acme\nseal\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = [json.loads(l) for l in r.stdout.splitlines()]
            self.assertTrue(lines[0]["unsealed"])
            self.assertTrue(lines[1]["token"].startswith("tok_"))
            self.assertTrue(lines[-1]["sealed"])
            r = run("verify", home=d)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_ff1_refuses_small_domain(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sh, _ = init(d)
            r = run("tokenize", "12345", "--mode", "ff1", home=d, shares=sh)
            self.assertEqual(r.returncode, 2)
            self.assertIn("domain", r.stderr)

    def test_ai_firewall_commands(self):
        root = Path(__file__).resolve().parent.parent / "examples"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sh, _ = init(d)
            for args in (("policy-load", str(root / "ai-policy.json")),
                         ("firewall-load", str(root / "firewall.json")),
                         ("caller-add", "care-1", "--role", "care", "--tenant", "acme")):
                r = run(*args, home=d, shares=sh)
                self.assertEqual(r.returncode, 0, r.stderr)
            r = run("redact", "--tenant", "acme", home=d, shares=sh,
                    stdin="card 4111 1111 1111 1111, mail jdoe@example.com")
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            self.assertNotIn("4111", out["text"])
            self.assertEqual([e["type"] for e in out["entities"]], ["PAN", "EMAIL"])
            doc = Path(d) / "note.txt"
            doc.write_text("Customer C-5 notes.\n\nLogin email jdoe@example.com.", encoding="utf-8")
            r = run("ingest", str(doc), "--tenant", "acme", home=d, shares=sh)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run("ask", "Which customer has login email jdoe@example.com?", "--caller", "care-1",
                    "--purpose", "customer-reply", "--detokenize", home=d, shares=sh)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["retrieved"], ["note.txt#0"])
            self.assertIn("jdoe@example.com", out["answer"])
            self.assertNotIn("jdoe@example.com", (Path(d) / "rag-index.json").read_text(encoding="utf-8"))
            self.assertEqual(run("verify", home=d).returncode, 0)

    def test_eval_ai_small(self):
        r = subprocess.run([sys.executable, "-m", "huddlekey", "eval-ai", "--docs", "40", "--runs", "20"],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("blocked 8/8", r.stdout)

    def test_demo_detects_everything(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            r = run("demo", "--keep", d, home=d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("all tampering detected", r.stdout)
            self.assertNotIn("\n  FAIL  ", r.stdout)
            self.assertIn("every attack in parts A, B, C and D was stopped or detected", r.stdout)


if __name__ == "__main__":
    unittest.main()
