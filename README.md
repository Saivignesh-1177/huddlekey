<p align="center">
  <img src="docs/header.png" width="100%" alt="huddlekey: Offline tokenization vault: per-record AES-256-GCM, split key custody, a signed Merkle ledger of every access. 172 tests (3 skipped); 100 / 100 bit flips detected; 0 / 1,097 standard-form values leaked">
</p>

Formerly BULLA. **Security status: not audited. Not for production custody of real assets.** Huddlekey has had no independent security audit and holds no PCI DSS or HIPAA attestation. Do not use it to hold real cardholder data, health records or other production secrets.

**An offline tokenization vault: each value sealed under its own AES-256-GCM key, keys split 3-of-5 across custodians, every access in a signed Merkle ledger, and raw values kept away from LLMs, RAG indexes and agent tools.** Last run: 172 tests pass (3 skipped), 100/100 single-bit flips and 100/100 ledger mutations detected, 0 of 1,097 standard-form values leaked.

[![CI](https://github.com/Saivignesh-1177/huddlekey/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/huddlekey/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/huddlekey)](https://github.com/Saivignesh-1177/huddlekey/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/huddlekey)](LICENSE)

<img src="docs/architecture.svg" width="100%" alt="Figure: one record through huddlekey/vault.py, the hufu keyring and the khipu ledger, with measured tamper and leak results">

<img src="docs/demo.svg" width="100%" alt="Terminal recording of python -m huddlekey demo: a flipped ciphertext bit and an edited tenant column are detected, a rewritten ledger fails verify, and all four demo parts pass">

The recording is a real run of `python -m huddlekey demo`; the full transcript is in [docs/demo.txt](docs/demo.txt).

## Quickstart

```bash
git clone https://github.com/Saivignesh-1177/huddlekey && cd huddlekey
python -m venv .venv
. .venv/bin/activate                        # Windows Git Bash: . .venv/Scripts/activate   PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt   # one dependency: cryptography
python -m huddlekey demo                        # 35 steps of attacks against the vault, custody, policy gate and AI firewall
```

The last line should be `Overall: every attack in parts A, B, C and D was stopped or detected`. In my clean-clone test on a
Windows laptop the whole block took 92 seconds: 75 for clone, venv and pip (mostly downloading `cryptography`), 17 for
the demo. Python 3.10 or newer, no network after the install, no API keys.

Then use the CLI yourself:

```bash
python -m huddlekey init                        # 3-of-5 custody and 4-of-5 recovery shares under ./.huddlekey/, prints the ledger key fingerprint
S="--share .huddlekey/custodians/custodian-1.share --share .huddlekey/custodians/custodian-3.share --share .huddlekey/custodians/custodian-5.share"
python -m huddlekey $S caller-add support-1 --role support --tenant acme
python -m huddlekey $S policy-load examples/policy.json
python -m huddlekey $S tokenize 4111111111111111 --tenant acme --class pan
python -m huddlekey $S detokenize tok_... --tenant acme --caller support-1 --purpose refund    # allowed by rule R1
python -m huddlekey $S detokenize tok_... --tenant acme --caller support-1 --purpose marketing # denied, exit 3
python -m huddlekey verify                      # needs no shares: the public key checks the whole ledger
```

Every command is in [docs/CLI.md](docs/CLI.md).

## What it does

| Part | Module | What you get |
|---|---|---|
| Token core and vault | `huddlekey/core.py`, `huddlekey/vault.py`, `huddlekey/ff1.py` | Random `tok_` tokens (160 bits), or NIST SP 800-38G FF1 when the format must be kept. Each value sealed with its own data key; the AAD binds token, tenant and key version, so a moved or edited record fails to open. KEK rotation re-wraps 32-byte DEKs only. |
| KHIPU ledger | `huddlekey/khipu.py`, `huddlekey/merkle.py` | Append-only log of every tokenize, detokenize and policy decision, failures included. Hash chain plus RFC 6962 Merkle tree, Ed25519-signed tree heads, inclusion and consistency proofs, group commit with fsync before any acknowledgement. |
| HUFU custody | `huddlekey/hufu.py`, `huddlekey/shamir.py`, `huddlekey/keyring.py`, `huddlekey/kms.py` | Root key split 3-of-5 with Shamir over GF(2^8), a separate 4-of-5 break-glass set, keys whole only in memory. Optional auto or dual unseal through AWS KMS, Azure Key Vault, OpenBao or Vault Transit, or PKCS#11. |
| KAUTILYA policy gate | `huddlekey/kautilya.py`, `examples/policy.json` | Every detokenize is a signed, fresh, tenant-bound request checked against a default-deny policy: explicit denies, time windows, max records, two-person approval, per-caller rate budgets. The decision is logged before anything is decrypted. |
| AI data firewall | `huddlekey/detect.py`, `huddlekey/normalize.py`, `huddlekey/firewall.py`, `huddlekey/gateway.py`, `huddlekey/rag.py` | OpenAI-compatible gateway, tokenize-before-index RAG and an MCP-style tool guard. The model only sees typed tokens; values come back only for a caller the policy allows, never because the model asked. |
| Ops | `huddlekey serve`, `huddlekey/metrics.py`, `Dockerfile`, `deploy/kubernetes/huddlekey.yaml` | `/healthz`, `/readyz`, Prometheus `/metrics` with no values in labels, non-root image pinned by digest, a restricted Kubernetes manifest. |

## Results

Rerun on 2026-12-07 for this README (Python 3.13.2, Windows 11, Intel Core i5-9300H laptop, 8 GB RAM).

**Tests:** `python -m unittest discover -s tests -t .` gave `Ran 172 tests ... OK (skipped=3)`. The skips are the
SoftHSM2 test (no HSM library here) and two tests that need the optional cloud SDKs. Inside them:

| Check | Result |
|---|---|
| Single-bit flips in sealed vault records | 100/100 detected |
| Random ledger mutations (edit, delete, swap, duplicate, truncate, insert a forged entry, with and without rehashing) | 100/100 detected |
| Random detokenize requests checked against an independent oracle | 10,000 requests, 0 unauthorized allows |
| Shamir perfect secrecy | exhaustive for t=2 (all 256 values per byte) and t=3 (all 65,536 pairs) |
| FF1 | all nine NIST SP 800-38G samples |

**Attack demo:** `python -m huddlekey demo` ends with `Part A result: all tampering detected`, `Part B result: 29/29 checks passed`,
`Part C result: 23/23 checks passed`, `Part D result: 19/19 checks passed`. Full output: [docs/DEMO-OUTPUT.md](docs/DEMO-OUTPUT.md).

**AI firewall:** `python -m huddlekey eval-ai` (400 synthetic documents, seed 1177, 1,253 labelled values, 624 hard negatives):

```
  ALL       1097    5    0      0.995    1.000             55/156
  hard negatives flagged: 5/624
  standard forms: 0/1097 leaked (0.00%)
  obfuscated forms (spelled out, dotted, no separators): 52/156 leaked (normalization off: 151/156)
  Phase 4 obfuscation corpus: 13/329 leaked (normalization off: 221/329)
  through the firewall, authorized caller:      120/120  (PAN as last-4 per policy, email/phone in full)
  blocked 8/8
Result: 0 leaks of configured types in standard forms, every injection blocked, Phase 4 checks passed
```

Read those numbers the way I do: I wrote both the generator and the detector, so 0/1097 on standard forms is a
regression gate, not a claim about real data. The informative lines are the 5 false positives on hard negatives (random
order ids that pass Luhn) and the obfuscated values that still get through (52 of 156). The 8 injection attacks run
against a mock model that obeys every instruction it sees.

**Latency:** on a quiet machine (`python -m huddlekey bench -n 1000`, fsync on), tokenize p50 6.2 ms, detokenize p50 3.4 ms,
a signed 10-record gate request p50 2.5 ms, and 16 threads sustained 2,458 tokenize and 4,483 detokenize ops/s through
group commit. Detokenize p99 stayed under the 50 ms target in every Phase 4 run there; tokenize p99 under 10 ms was not reliably met,
and I don't claim it. My rerun today was on a machine busy with other jobs and came out 2 to 10 times slower; both runs
are in [docs/RESULTS.md](docs/RESULTS.md) with the per-phase tables and how I read them.

## Why this exists

Most of the large tokenization and custody losses I studied did not come from someone breaking AES; they came from a
valid identity calling detokenize when it should not have, or from someone with database access editing a record or a
log. I wanted a vault where a single key file is not enough to read data, where every access (including the failed
ones) lands in a log that an auditor can check with a public key, and where a request needs a signed identity, a
purpose the policy allows and sometimes a second person. Then LLM pipelines became the place values leak most
casually, so the same gate now sits in front of prompts, RAG indexes and tool calls.

The longer version, with the design decisions and tradeoffs for each part, is in [docs/DESIGN.md](docs/DESIGN.md).

## How it compares

Different tools solve parts of this. These are the categories I would look at, and where Huddlekey sits:

| | Huddlekey | HashiCorp Vault Transform secrets engine | Managed cloud tokenization / DLP APIs | Microsoft Presidio | Transparency logs (Trillian, Sigstore Rekor) |
|---|---|---|---|---|---|
| What it is | Single-process Python library and CLI, runs offline | Secrets engine in Vault Enterprise (FPE, masking, tokenization) | Hosted service APIs from a cloud provider | Open-source PII detection and anonymization SDK | Open-source append-only Merkle logs |
| Stores values for later detokenization | Yes, AES-256-GCM envelope per record | Yes | Depends on the service | No (it transforms text) | No |
| Who may detokenize | Signed request, default-deny policy, two-person rule, rate budgets, logged before decrypt | Vault ACL policies and auth methods | Cloud IAM | Not applicable | Not applicable |
| Tamper-evident record of access | Merkle tree plus hash chain, Ed25519 tree heads | Vault audit devices | Provider audit logs | No | Yes, this is their purpose |
| Finds sensitive values in free text | Regex plus validators and a normalization pass; no ML | No | Yes in DLP-style services | Yes, NER models plus regex | No |
| Operations maturity | Portfolio project, one replica, never run against a live KMS | Production service with HA | Managed by the provider | Library you embed and operate | Trillian backs Certificate Transparency logs; Rekor is Sigstore's public log |

Huddlekey's specific angle is that the detokenize decision, the ledger entry and the AI firewall are one path: a value
leaves only through the gate, and the model cannot change who the caller is.

## When not to use it

- You need a production tokenization service with HA, support and an assessor-friendly paper trail. Use a managed
  service or Vault Enterprise. Huddlekey has one ledger writer and therefore one replica.
- You need FIPS 140-validated cryptography. Huddlekey is not validated; [docs/DESIGN.md](docs/DESIGN.md#fips-mode-a-note-not-a-claim) explains what running it on a FIPS provider would and would not give you.
- You need to find names, addresses or free-text medical details. The detector is regex plus validators for the types
  you configure; Presidio or an NER model is the right tool for that.
- You want a public, witnessed transparency log. KHIPU is a local ledger; independent witnesses are on the roadmap.

## Architecture

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
  app[Apps and services] -->|signed detokenize| gate
  llm[LLM apps and agents] --> fw[AI data firewall<br/>detect.py, normalize.py, firewall.py, gateway.py]
  fw -->|tokens only| up[Upstream model / RAG index]
  fw -->|reveal request| gate[kautilya.py<br/>policy gate]
  gate -->|allow| core[core.py + vault.py<br/>AES-256-GCM envelope]
  hufu[hufu.py + shamir.py + kms.py<br/>3-of-5 unseal] -->|KEKs| core
  gate -->|every decision| khipu[khipu.py + merkle.py<br/>signed Merkle ledger]
  core -->|every op| khipu
  khipu --> aud[Auditor: verify with the public key]
```

Module by module, with the file layout: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). A guided reading order for the
code: [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md).

## Limits

The full list, phase by phase, is in [docs/LIMITS.md](docs/LIMITS.md). The ones I would raise first:

- **An unsealed process holds every key.** Sealing limits the window; it does not remove the risk.
- **One machine deals all the shares** at `init`, and share files are not encrypted to each custodian.
- **The pinned ledger key fingerprint is only as good as where it is kept.** Without `--pin`, a host-level attacker who rewrites the ledger from genesis with a new key passes local `verify`.
- **The gate (and the gateway) hold every caller's HMAC key,** so a compromised unsealed gate can impersonate callers.
- **Time trusts the local clock, and purpose is caller-asserted:** signed and logged, not verified.
- **Regex detection misses things:** 52 of 156 obfuscated values still reach the model, and names, addresses and free text are not detected at all.
- **Images, audio and files are not opened:** a photo of a card goes to the model as it is.
- **Injection can still choose within an entitlement:** it cannot change the caller, purpose, class or tool, but it can make the model mention records the caller is allowed to see.
- **No key provider was tested against the live service,** the container image was never built and the manifest never applied.
- **One replica.** The ledger has one writer.
- **Not FIPS 140-validated.**

## Roadmap

From the design doc, with what is done so far:

1. Split: Shamir t-of-n root key and quorum unseal (done); PKCS#11 key provider (done in Phase 4, live HSM test pending); FROST signing (deferred, see [docs/LIMITS.md](docs/LIMITS.md)).
2. Judge: policy engine with quotas, two-person rule, time windows and break-glass (done); last-4 masking and tool-scoped rules (done in Phase 3); quorum-signed policy changes (next).
2b. AI firewall: detector, OpenAI-compatible gateway, tokenize-before-index RAG, MCP-style tool guard, eval harness (done, Phase 3); obfuscation normalization (done, Phase 4); ML NER behind the same interface, streaming with a hold-back buffer, record-level ownership in policy (next).
2c. Run it: KMS and HSM key providers with auto and dual unseal, group commit, health, readiness and metrics, container image and Kubernetes manifest (done, Phase 4); dual-mode rewrap ceremony, Vault Kubernetes auth, a live provider test matrix, a FIPS provider run (next).
3. Watch: canary tokens and anomaly detection on the decision stream KHIPU now records.
4. Heal: risk-triggered rotation with bounded autonomy.
5. Witness: co-signed tree heads, split-view detection, hybrid PQC signatures.
6. Mint: asset-token module with threshold approval.
7. Forty Ways: an attack scenario harness and scorecard.

## Documentation

| Doc | What is in it |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | Why it is built this way, the names, and every part phase by phase with decisions and tradeoffs |
| [docs/RESULTS.md](docs/RESULTS.md) | Full benchmark and eval outputs, Phase 2 to Phase 4, the test inventory, and how I read them |
| [docs/LIMITS.md](docs/LIMITS.md) | What each phase does not protect against |
| [docs/DEMO-OUTPUT.md](docs/DEMO-OUTPUT.md) | Annotated output of all 35 demo steps |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data flow and file layout |
| [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) | Reading order for the code, and questions a reviewer would ask |
| [docs/CLI.md](docs/CLI.md) | Every command and environment variable |

The names (huddlekey, khipu, hufu, Kautilya) come from historical record-keeping and authorization devices; the short
history and the caveats about each are in [docs/DESIGN.md](docs/DESIGN.md#the-names).

## Data

All sample data is public test data: card-network test PANs (4111111111111111, 5555555555554444, 378282246310005), example.com addresses, and in Phase 3 the two SSA-voided SSNs, phone numbers from ranges reserved for fiction, textbook or `TEST`-bank IBANs, AWS's documented example key, and random strings for secrets. No keys, shares or API keys are committed. `.huddlekey/`, share files, caller key files and the sealed keyring are git-ignored.

## Contributing

Issues, ideas and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the
[good first issues](https://github.com/Saivignesh-1177/huddlekey/issues?q=is%3Aopen+label%3A%22good+first+issue%22).
Report security problems privately, see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). I moved from MIT to Apache-2.0 before taking outside contributions: it adds an explicit patent grant, which matters to the companies that would run this.
