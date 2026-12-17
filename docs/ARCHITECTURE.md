# Huddlekey architecture

This page is the map: what the parts are, how a request moves through them, and which file holds what. The
reasons behind each choice are in [DESIGN.md](DESIGN.md); a reading order for the code, with the functions to
read first in each file, is in [WALKTHROUGH.md](WALKTHROUGH.md).

![Figure: one record through huddlekey/vault.py, the hufu keyring and the khipu ledger](architecture.svg)

## Components and trust boundaries

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart TB
  subgraph callers[Callers, outside the trust boundary]
    app[Apps and services<br/>HMAC-signed requests]
    agent[LLM apps and agents]
  end
  subgraph proc[Huddlekey process, unsealed]
    gw[gateway.py<br/>/v1/chat/completions, /v1/redact, /v1/tool-call]
    fw[firewall.py<br/>redact, sweep, reveal, tool guard]
    det[detect.py + normalize.py<br/>regex, validators, span map]
    gate[kautilya.py<br/>signed request, default-deny policy]
    core[core.py<br/>tokenize, detokenize, FF1]
    kr[keyring.py<br/>KEKs, commitment key, Ed25519 key, caller keys]
  end
  subgraph disk[State directory, assumed editable by an attacker]
    vault[(vault.db<br/>vault.py envelope records)]
    log[(khipu.jsonl + head<br/>khipu.py, merkle.py)]
    sealed[(keyring.sealed<br/>custody.json)]
    idx[(rag-index.json<br/>tokens only)]
  end
  shares[Custodian shares 3-of-5<br/>recovery shares 4-of-5]
  kms[KMS or HSM<br/>kms.py, optional]
  up[Upstream model]
  aud[Auditor<br/>public key + pinned fingerprint]

  app --> gate
  agent --> gw --> fw
  fw --> det
  fw -->|reveal, one request per class| gate
  fw -->|tokens only| up
  fw --> idx
  gate -->|allow| core
  core --> vault
  gate -->|decision first| log
  core -->|every op, receipt back| log
  shares -->|hufu.py unseal| kr
  kms -->|auto or dual unseal| kr
  sealed --> kr
  kr --> core
  kr -->|signs tree heads| log
  log --> aud
```

What crosses each boundary:

- **Into the process:** signed requests (KAUTILYA HMAC over the request, or the gateway's HTTP signature over method,
  path, caller, purpose, detokenize flag, timestamp, nonce and body hash), share files or a KMS unwrap, and the
  pinned policy and firewall config, whose hashes live inside the sealed keyring.
- **To disk:** only ciphertext, wrapped keys, keyed commitments and tokens. A test scans the state directory for the
  KEK, commitment key and signing key in raw, base64 and hex.
- **To the model and the index:** typed tokens such as `[PAN_tok_...]`, labelled secret redactions, or FF1 digits
  where the config asks for format preservation.
- **To the auditor:** the ledger and the public key. `huddlekey verify --pin FP` needs no shares.

## A detokenize request, step by step

1. The caller signs `{caller, tenant, purpose, tokens, ts, nonce}` with its API key (`kautilya.make_request`).
2. `Gate.decide` checks, in order: policy integrity against the pinned hash, shape, signature, freshness (120 s),
   replay, tenant binding, explicit denies, a matching allow rule (role, tenant, purpose, every token's class from the
   ledger), time window, max records, two-person approval, rate budget. The first failure decides.
3. The decision is staged in KHIPU before anything is decrypted.
4. For an allow, `core.detokenize` opens each record: unwrap the DEK under `KEK[v]` with AAD `token | tenant | v`,
   then open the value with AAD `token | tenant | alg`. Any edited byte, tenant or key version fails authentication,
   and the failure is logged too.
5. Each detokenize entry carries the decision's seq. One group commit makes the whole request durable, then the
   tree head is signed and the values are returned.

## Unseal paths

| Path | Needs | Code |
|---|---|---|
| Custody | 3 of 5 custodian shares, each checked against its commitment in `custody.json` | `hufu.unseal` |
| Break-glass | 4 of 5 recovery shares and a written reason; logged before keys are handed back; expires after 15 minutes by default | `hufu.unseal`, `keyring._live` |
| Auto | the KMS or HSM alone (a third wrap slot) | `hufu.unseal_auto`, `kms.py` |
| Dual | 3 custodian shares and the KMS, set at init | `keyring.dual_wrap` |

All four open the same keyring data key (KDK), which wraps the keyring body. The recovery wrap never depends on a
provider.

## File layout

```
huddlekey/
  core.py         token core: init/open/seal, vault and FF1 modes, commitments, ledger calls
  shamir.py       Shamir secret sharing over GF(2^8)
  hufu.py         custody: share sets, commitments, quorum unseal, break-glass
  keyring.py      the unsealed keyring: KEKs, keys, callers, sealed file format, wipe
  kautilya.py     policy parsing, signed requests, the gate
  vault.py        AES-256-GCM envelope records in SQLite, AAD binding, re-wrap
  ff1.py          NIST SP 800-38G FF1 (no FF3/FF3-1)
  khipu.py        hash-chained ledger, Ed25519-signed tree head, verify, receipts
  merkle.py       RFC 6962 hashing, inclusion and consistency proofs
  demo.py         demo part A (Phase 1 tamper demo)
  demo_phase2.py  demo part B (custody and policy attacks)
  detect.py       Phase 3 detector: built-in types, custom regex and dictionary entities, config parsing
  firewall.py     Phase 3 firewall: redact, sweep, reveal, chat, tool guard, mock and HTTP upstreams
  gateway.py      Phase 3 HTTP gateway: signed requests, /v1/chat/completions, /v1/redact, /v1/tool-call
  rag.py          Phase 3 tokenize-before-index RAG with a pure-Python TF-IDF index
  evalai.py       Phase 3 eval harness: synthetic corpus, detection, leaks, utility, injection, latency
  demo_phase3.py  demo part C (AI firewall)
  kms.py          Phase 4 key providers: local, AWS KMS, Azure Key Vault, OpenBao/Vault Transit, PKCS#11
  devtransit.py   Phase 4 loopback stand-in for the Transit engine (demo and tests only)
  normalize.py    Phase 4 obfuscation pass with a span map back to the original text
  metrics.py      Phase 4 Prometheus counters, histograms and gauges
  demo_phase4.py  demo part D (KMS, group commit, obfuscation, service endpoints)
  bench.py        latency measurement, single and multi-threaded
  cli.py          argument parsing and the unseal session
examples/policy.json
examples/ai-policy.json   Phase 3 sample policy (tools, reveal)
examples/firewall.json    Phase 3 sample firewall config (MRN, code names)
requirements-kms.txt      Phase 4 optional SDKs (boto3, azure-keyvault-keys, azure-identity, python-pkcs11)
Dockerfile, .dockerignore Phase 4 non-root image, base pinned by digest
deploy/kubernetes/huddlekey.yaml  Phase 4 namespace, Deployment, Service, NetworkPolicy (restricted Pod Security)
tests/            172 unittest tests (fakes.py holds the KMS fakes)
docs/WALKTHROUGH.md
```

All sample data is public test data: card-network test PANs (4111111111111111, 5555555555554444, 378282246310005), example.com addresses, and in Phase 3 the two SSA-voided SSNs, phone numbers from ranges reserved for fiction, textbook or `TEST`-bank IBANs, AWS's documented example key, and random strings for secrets. No keys, shares or API keys are committed. `.huddlekey/`, share files, caller key files and the sealed keyring are git-ignored.
