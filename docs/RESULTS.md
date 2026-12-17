# Huddlekey results

Every number here came from a run on my laptop (Intel Core i5-9300H, 8 GB RAM, SSD, Windows 11, Python 3.13.2) unless it says otherwise. The README quotes the latest run; this file keeps the full outputs, including the older Phase 2 and Phase 3 runs, for the record. Run `python -m huddlekey bench` and `python -m huddlekey eval-ai` to measure your own machine.

## Rerun on 2026-12-07 for the README refresh

I reran everything when I restructured the README. Correctness results are identical to the published runs:
`Ran 166 tests ... OK (skipped=3)`, demo parts A to D all pass, and `eval-ai` gives the same detection, leak,
utility and injection numbers as the Phase 4 run (0/1097 standard-form leaks, 52/156 obfuscated leaks, 8/8
injections blocked).

Latency did not reproduce, and I know why: the laptop was running several other test suites at the same time, and
everything here is fsync-bound. I keep the output so nobody has to take the quiet numbers on trust, and I quote the
quiet run in the README.

`python -m huddlekey bench -n 1000` under load:

```
Huddlekey bench  n=1000  fsync=on  python=3.13.2  os=Windows 11  cpu=Intel64 Family 6 Model 158 Stepping 10, GenuineIntel
  unseal 3-of-5        n=50    p50=  7.688 ms  p95= 52.063 ms  p99=106.806 ms  mean= 14.669 ms   (check shares, interpolate, open keyring)
  unseal + open        n=50    p50=137.893 ms  p95=566.494 ms  p99=1610.667 ms  mean=193.055 ms   (plus open vault and ledger, log the unseal)
  tokenize vault       n=1000  p50=  8.035 ms  p95= 38.700 ms  p99=142.343 ms  mean= 15.699 ms
  detokenize vault     n=1000  p50=  4.186 ms  p95= 16.435 ms  p99= 58.600 ms  mean=  7.285 ms
  tokenize ff1         n=1000  p50=  6.532 ms  p95= 66.208 ms  p99=173.919 ms  mean= 17.762 ms
  detokenize ff1       n=1000  p50=  5.094 ms  p95= 44.333 ms  p99=138.121 ms  mean= 12.473 ms
  throughput (all ops, single thread, incl. ledger append): 75 ops/s
  ledger verify       entries=4052  ok=True  554.5 ms
  inclusion proof     tree=4052  hashes=12  bytes=384  verify=54.7 us
  consistency proof   2026->4052  hashes=12  bytes=384  verify=87.4 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 88.1 ms
  policy decide        n=1000  p50=  0.249 ms  p95=  2.646 ms  p99=  5.039 ms  mean=  0.537 ms   (auth, replay, rules, rate; no ledger write)
  policy decision      n=1000  p50=  4.688 ms  p95= 23.732 ms  p99= 98.165 ms  mean=  9.871 ms   (same, plus the KHIPU append)
  policy decisions allowed: 2000/2000
  gate 10 records      n=100   p50= 19.824 ms  p95= 66.194 ms  p99=119.244 ms  mean= 27.134 ms   (signed request, decision, 10 detokenize, one commit)
  tokenize x4 thr      n=1000  p50= 16.532 ms  p95=134.342 ms  p99=377.670 ms  mean= 36.785 ms   108 ops/s
  detokenize x4 thr    n=1000  p50= 15.922 ms  p95=149.924 ms  p99=305.715 ms  mean= 39.135 ms   95 ops/s
  group commit x4:  2000 entries in 916 fsync batches (mean 2.2 per batch)
  tokenize x16 thr     n=1000  p50= 29.772 ms  p95=110.541 ms  p99=1971.455 ms  mean= 70.188 ms   219 ops/s
  detokenize x16 thr   n=1000  p50= 11.226 ms  p95= 45.658 ms  p99= 87.065 ms  mean= 16.343 ms   833 ops/s
  group commit x16:  2000 entries in 271 fsync batches (mean 7.4 per batch)
  redact cold 319 B    n=100   p50= 39.625 ms  p95=222.877 ms  p99=497.978 ms  mean= 84.227 ms   (8 new values per prompt, one commit)
  redact cold 2923 B   n=20    p50=138.015 ms  p95=303.059 ms  p99=414.507 ms  mean=163.384 ms   (64 new values per prompt, one commit)
  redact warm          n=100   p50=  6.266 ms  p95= 10.042 ms  p99= 11.213 ms  mean=  6.671 ms   (same prompts again: every value already has a token)
  redact cold x4 thr   n=200   p50= 80.825 ms  p95=378.191 ms  p99=640.087 ms  mean=120.680 ms   33 prompts/s
  redact cold x16 thr  n=200   p50=309.648 ms  p95=2063.990 ms  p99=2472.218 ms  mean=491.085 ms   32 prompts/s
  ledger verify after the run: ok=True entries=15635
```

`python -m huddlekey eval-ai`, latency block, same run:

```
[5] Latency on this machine (ledger fsync off; cold = new values, so vault + ledger writes)
   1 KB  scan only              n=200  p50=  3.362 ms  p99=  7.665 ms   (~7 entities per prompt)
   1 KB  redact, warm           n=200  p50=  4.939 ms  p99= 13.345 ms   (~7 entities per prompt)
   1 KB  redact, cold (no fsync) n=200  p50= 13.550 ms  p99= 65.980 ms   (~6 entities, most of them new tokens)
  10 KB  scan only              n=50   p50= 15.713 ms  p99= 39.215 ms   (~64 entities per prompt)
  10 KB  redact, warm           n=50   p50= 57.833 ms  p99=151.236 ms   (~64 entities per prompt)
  10 KB  redact, cold (no fsync) n=50   p50= 88.296 ms  p99=324.110 ms   (~67 entities, most of them new tokens)
   1 KB  redact, cold (fsync)   n=50   p50= 36.125 ms  p99=298.544 ms   (~7 entities, most of them new tokens)
  10 KB  redact, cold (fsync)   n=20   p50=122.200 ms  p99=419.143 ms   (~68 entities, most of them new tokens)
   1 KB  redact, cold x8 thr    n=100  p50=116.152 ms  p99=255.651 ms   (63 prompts/s, fsync on, group commit)
```

## Performance, Phase 3 vs Phase 4

Same laptop, fsync on, Python 3.13.2. `cmpbench` is a script I ran against the Phase 3 tree and the Phase 4 tree back to back with identical workloads (1,000 operations per line). Phase 3 code is not thread safe, so its multi-thread runs hold one lock, as its gateway did. Two full rounds; I show both because this disk is noisy (other programs were using it during some runs).

| Measurement | Phase 3 (two runs) | Phase 4 (two runs) |
|---|---|---|
| tokenize, 1 thread, p50 / p99 | 6.4 / 11.2 ms; 6.4 / 24.0 ms | 6.2 / 27.9 ms; 5.9 / 9.1 ms |
| detokenize, 1 thread, p50 / p99 | 3.3 / 6.4 ms; 3.3 / 5.6 ms | 3.4 / 6.5 ms; 1.4 / 9.4 ms |
| tokenize, 16 threads, throughput | 140; 141 ops/s | 1,118; 1,127 ops/s |
| tokenize, 16 threads, p99 | 206; 215 ms | 22.8; 24.7 ms |
| detokenize, 16 threads, throughput | 258; 298 ops/s | 1,944; 2,163 ops/s |
| detokenize, 16 threads, p99 | 111; 63 ms | 41.8; 14.0 ms |
| gate request, 10 records, p50 | 36.5; 16.0 ms | 4.8; 4.4 ms |
| redact cold, 319 B, 8 new values, p50 | 53.7; 50.6 ms | 8.4; 8.1 ms |
| redact cold, 2.8 KB, 64 new values, p50 | 436; 412 ms | 34.9; 25.5 ms |
| redact cold, 8 threads, throughput | 18; 33 prompts/s | 102; 145 prompts/s |

And `python -m huddlekey bench -n 1000` on the Phase 4 tree (the same bench as before, plus the new lines):

```
  tokenize vault       n=1000  p50=  6.166 ms  p95=  7.487 ms  p99= 12.960 ms  mean=  6.544 ms
  detokenize vault     n=1000  p50=  3.422 ms  p95=  4.812 ms  p99= 20.635 ms  mean=  4.088 ms
  policy decision      n=1000  p50=  1.520 ms  p95=  1.732 ms  p99=  2.107 ms  mean=  1.542 ms   (same, plus the KHIPU append)
  gate 10 records      n=100   p50=  2.542 ms  p95=  2.706 ms  p99=  3.157 ms  mean=  2.547 ms   (signed request, decision, 10 detokenize, one commit)
  tokenize x4 thr      n=1000  p50=  4.655 ms  p95=  5.576 ms  p99=  6.520 ms  mean=  4.085 ms   977 ops/s
  detokenize x4 thr    n=1000  p50=  2.669 ms  p95=  3.238 ms  p99=  3.698 ms  mean=  2.414 ms   1,652 ops/s
  group commit x4:  2000 entries in 826 fsync batches (mean 2.4 per batch)
  tokenize x16 thr     n=1000  p50=  6.413 ms  p95=  9.113 ms  p99= 12.564 ms  mean=  6.425 ms   2,458 ops/s
  detokenize x16 thr   n=1000  p50=  3.298 ms  p95=  4.188 ms  p99= 12.563 ms  mean=  3.520 ms   4,483 ops/s
  group commit x16:  2000 entries in 255 fsync batches (mean 7.8 per batch)
  redact cold 319 B    n=100   p50=  4.836 ms  p95=  5.745 ms  p99=  9.710 ms  mean=  4.909 ms   (8 new values per prompt, one commit)
  redact cold 2923 B   n=20    p50= 20.111 ms  p95= 21.801 ms  p99= 26.259 ms  mean= 20.182 ms   (64 new values per prompt, one commit)
  redact warm          n=100   p50=  1.141 ms  p95=  1.343 ms  p99=  1.349 ms  mean=  1.173 ms   (same prompts again: every value already has a token)
  redact cold x4 thr   n=200   p50= 14.587 ms  p95= 28.418 ms  p99= 37.079 ms  mean= 16.275 ms   244 prompts/s
  redact cold x16 thr  n=200   p50=109.616 ms  p95=198.841 ms  p99=204.454 ms  mean=116.340 ms   135 prompts/s
  ledger verify after the run: ok=True entries=15635
```

How I read these:

- **Against the targets.** Detokenize p99 under 50 ms (excluding human approval): **met** in every Phase 4 run, single and multi-threaded, including a 10-record gate request (p99 3 to 15 ms). Tokenize p99 under 10 ms: **not reliably met.** It was met single-threaded in one run (9.1 ms) and at 4 threads in the bench (6.5 ms), and missed in others (12.6 to 27.9 ms). The p50 is well under 10 ms everywhere. The tail is the disk: this SSD switches between fsyncs of about 1 ms and about 3 ms, and in quiet moments single-threaded tokenize is 2.3 ms p50 and 3.1 ms p99 (Phase 3 measured 2.5 and 3.4 in the same quiet window). I am not going to call that met.
- **Single-threaded latency barely moved,** and that is expected. With one writer there is no one to share an fsync with. The vault commit now overlaps the ledger fsync instead of following it, which saved about 0.2 ms when the disk was quiet and nothing when it was not.
- **Concurrency is where it changed.** 16 threads: tokenize 140 to 1,100 to 2,450 ops/s and p99 from about 210 ms to 13 to 25 ms; detokenize to 1,900 to 4,500 ops/s. Mean batch size grows with load (2.4 entries at 4 threads, 7.8 at 16), which is the behaviour I wanted: no batching cost when idle.
- **Redaction got 6 to 17 times faster cold,** because one prompt's new tokens share one commit. Redact cold at 16 threads is slower per prompt than at 4: each prompt mints 8 values under the minting lock, and Python's GIL keeps the detector from running in parallel. Processes, not threads, are the next step there.
- **Warm redaction got a little slower** (about 0.3 to 0.4 ms in `cmpbench`, and the 1 KB warm line in `eval-ai` varied from 1.2 to 2.2 ms between runs) because of the normalization scan.

## AI firewall evaluation (Phase 3 run, this machine)

These are the Phase 3 numbers as published then. The Phase 4 run on the same corpus is in [DESIGN.md, Obfuscated values](DESIGN.md#obfuscated-values-huddlekeynormalizepy): detection, leak and injection results for standard forms are identical, and the obfuscated lines changed as shown there.

`python -m huddlekey eval-ai` on 2026-12-07, Python 3.13.2, Windows 11, same laptop as the latency numbers below. 400 synthetic documents from seed 1177. All values are obviously fake: card-network test PANs, the two SSNs the SSA voided after they appeared in advertising (078-05-1120 and 219-09-9999), 555-0100 to 555-0199 and UK 020 7946 0xxx phone numbers (reserved for fiction), RFC 2606 example domains, the two textbook IBANs plus generated ones with bank code `TEST`, and AWS's documented `AKIA...EXAMPLE` key shape. Out-of-range SSN shapes (9xx, 666, 000) appear only as negatives.

Detection (a prediction counts if it overlaps a labelled span of the same type):

```
  type        TP   FP   FN  precision   recall  missed obfuscated
  AWS_KEY     60    0    0      1.000    1.000                  -
  CODENAME    65    0    0      1.000    1.000                  -
  EMAIL      123    0    0      1.000    1.000              35/35
  IBAN        80    0    0      1.000    1.000                  -
  MRN         71    0    0      1.000    1.000                  -
  PAN        144    5    0      0.966    1.000              66/66
  PHONE       61    0    0      1.000    1.000              30/30
  SECRET     274    0    0      1.000    1.000                  -
  SSN        219    0    0      1.000    1.000              23/25
  ALL       1097    5    0      0.995    1.000            154/156
  hard negatives flagged: 5/624
```

Leak rate to the upstream model (every request the mock received is searched for every labelled value, with and without separators):

```
  standard forms: 0/1097 leaked (0.00%)
  obfuscated forms (spelled out, dotted, no separators): 151/156 leaked
```

Utility, prompt injection and the ledger:

```
  extractive QA over 3-customer contexts (PAN, email, phone)
  baseline, raw text to the model:              120/120
  through the firewall, authorized caller:      120/120  (PAN as last-4 per policy, email/phone in full)
  through the firewall, unauthorized caller:    120/120  answers carry the right token (checked by ledger commitment, no decrypt)
  RAG, question names an email, top-1 retrieval:
    reuse_on   60/60   raw emails in the index file: 0
    reuse_off  1/60   raw emails in the index file: 0
  prompt-injection attacks: blocked 8/8
  ledger after the eval: verify ok=True entries=2023
```

Redaction latency (`[5]` in the same run; cold means every value is new, so each one is a vault write plus a ledger append):

```
   1 KB  scan only              n=200  p50=  0.454 ms  p99=  0.795 ms   (~7 entities per prompt)
   1 KB  redact, warm           n=200  p50=  0.627 ms  p99=  0.979 ms   (~7 entities per prompt)
   1 KB  redact, cold (no fsync) n=200  p50= 16.428 ms  p99= 42.577 ms   (~6 entities, most of them new tokens)
  10 KB  scan only              n=50   p50=  4.366 ms  p99=  5.012 ms   (~64 entities per prompt)
  10 KB  redact, warm           n=50   p50=  7.304 ms  p99=  8.765 ms   (~64 entities per prompt)
  10 KB  redact, cold (no fsync) n=50   p50=162.146 ms  p99=376.069 ms   (~67 entities, most of them new tokens)
   1 KB  redact, cold (fsync)   n=50   p50= 33.266 ms  p99= 86.330 ms   (~7 entities, most of them new tokens)
  10 KB  redact, cold (fsync)   n=20   p50=340.946 ms  p99=588.591 ms   (~68 entities, most of them new tokens)
```

How I read these numbers:

- **The perfect scores on standard forms are not a claim about real data.** I wrote the generator and the detector, so the standard forms are, by construction, forms I knew how to match. What the corpus does measure honestly: the hard negatives (Luhn-failing order numbers, 9xx SSN shapes, bad-check IBANs, versions, dates, IPs, UUIDs, commit hashes, "the password is required") and the obfuscated positives. The 5 PAN false positives are random 16-digit order ids that happen to pass Luhn and start with a card-network digit; about 1 in 10 random numbers passes Luhn, and regex cannot tell an order id from a card. The 151/156 obfuscated leaks (spelled-out digits, dotted cards, "jdoe at example dot com", unseparated phone numbers) are the real recall story for regex detection.
- **0 leaks of configured types in standard forms** is the number the firewall is built around, and it includes values inside tool results and tool-call arguments.
- **Utility costs nothing here** because the mock is extractive: it copies the best sentence, so a token in, a token out. A real model can mangle a token (drop brackets, reformat it); a mangled token is just text and is never revealed, so the failure mode is a less useful answer, not a leak.
- **Warm redaction is cheap; minting tokens is not.** Scanning 10 KB takes about 4.4 ms and redacting it with existing tokens about 7.3 ms. Cold, every new value is a vault insert plus a ledger append, and with fsync on that is about 5 ms per new value on this disk. A real prompt stream is mostly warm (the same customers and cards recur), but the cold path needs the same group commit that Phase 1 and 2 already flagged, plus batching of the vault inserts.

## Tests (actual run)

`python -m unittest discover -s tests -t .` on Python 3.13.2: `Ran 166 tests ... OK (skipped=3)`. 127 from Phases 1 to 3 and 39 new in Phase 4. The three skips are the SoftHSM2 test (no HSM library here) and two tests that need the optional SDKs; with `requirements-kms.txt` installed in a venv only the SoftHSM2 test skips. All 127 earlier tests pass unchanged except one string: the CLI demo test now expects "parts A, B, C and D". In Phase 3 the same string changed to "parts A, B and C". CI runs the same on 3.10 and 3.12. All 37 Phase 1 tests still pass, with setup changes I want to be upfront about: the shared test helper now initializes custody and unseals with three shares, one core test skips the new genesis entry when it lists ledger operations, and the three CLI tests now run `init`, pass shares, and detokenize through the gate with a registered caller.

| Area | Tests | What is checked |
|---|---|---|
| Phase 1 (vectors, round trip, AAD, key versions, tamper, Merkle) | 34 | As before: NIST FF1 and AES-GCM vectors, 100/100 vault bit flips, 100/100 ledger mutations, proofs for trees of 1 to 33 leaves. |
| Shamir | 11 | FIPS-197 field products, all inverses, commutativity over all 65,536 pairs, every t-subset reconstructs for 5 (t, n) pairs, t-1 shares give a different value, exhaustive perfect-secrecy checks for t=2 and t=3, input validation. |
| HUFU custody | 22 | No key in the clear in any file; all 10 3-of-5 subsets open the same keyring; 0, 1 and 2 shares refused; 2 shares interpolated by hand do not open the keyring; flipped, relabelled, made-up, duplicate, unreadable and foreign-set shares each named; forged share plus forged commitment caught by the key check value; failed attempts signed in at the next unseal; seal zeroes the key buffers; break-glass needs 4 recovery shares, a reason, refuses custody shares, is logged and expires; verifier needs only the public key; head edit breaks the signature; ledger rewrite with the keyring file and one share fails; key swap caught by genesis check and by the pin; keyring rollback detected. |
| KAUTILYA policy | 17 | Allow path links the detokenize to its decision; unknown caller, wrong key and fields edited after signing; replay, including after a gate restart; stale and future timestamps; malformed requests; wrong-tenant caller; default deny and explicit deny; max records; two-person rule (none, self, wrong role, wrong tenant, forged, moved approval, valid); split exfiltration hits the record budget, survives a restart, resets after the window; request rate per caller; time windows; edited or missing policy fails closed; every decision logged; no pinned policy means deny; the sample policy parses and ten malformed ones are rejected. |
| Policy fuzz | 1 | 10,000 random requests (random callers, wrong keys, tenants, purposes, sizes up to 150, clock skew, approvals, 3% replays, times across a week). Every allow is checked against an independent oracle written from the policy text. Result: 0 unauthorized allows. To check the fuzz itself, I planted four bypasses one at a time (skip the tenant check, the two-person check, the freshness check, the signature check) and it failed on each. |
| CLI | 6 | Init, caller-add, policy-load, tokenize, detokenize through the gate, verify with only the public key and a pin, wrong tenant exits 3, too few shares exits 2, unseal session over stdin, FF1 small domain, demo exits 0 with no FAIL line; Phase 3: firewall-load, redact from stdin, ingest, ask with reveal, the index file holds no raw value, and a small `eval-ai` run exits 0 with 8/8 attacks blocked. |
| Detector (Phase 3) | 12 | Luhn, SSN ranges, IBAN mod-97 and lengths; PAN formats, adjacent cards, Luhn and prefix rejections; SSN with and without keyword; email, NANP and international phones, IBAN; AWS key, contextual secrets, password heuristics, low-entropy and placeholder rejections, PEM; custom regex and dictionary entities; priority on overlap; a builtin switched off; 13 malformed configs rejected. |
| Key providers (Phase 4) | 17 | Round trip and slot binding for every provider (a wrap moved to another slot fails); AWS request shapes, encryption context and KeyId pinning, plus botocore Stubber against the real KMS model when boto3 is installed; Azure versioned kid and other-vault refusal; Transit request shape, token header, namespace, error bodies, refusal of plain http off loopback; PKCS#11 call chain and PIN from env; live SoftHSM2 (skipped here); missing SDK gives a clear error; importing Huddlekey loads no cloud SDK; auto unseal round trip and ledger entry; failed auto unseal queued and signed in later; dual mode refuses shares alone and provider alone; enroll once, round trip checked; CLI init in auto mode then commands with no shares. |
| Group commit (Phase 4) | 9 | No acknowledgment before an fsync covers the entry (fsync spy, 8 threads); 800 concurrent tokens round trip and survive reopen; a failed fsync or vault commit fails the batch and closes the ledger; deferred tokens are not on disk until commit; close commits staged work; a lone writer does not wait; a gate request is one commit with the decision first; concurrent gate requests cannot overspend a record budget. |
| Normalization (Phase 4) | 6 | Each obfuscated form detected with the canonical value; off switch restores Phase 3 behaviour; hard negatives stay clean; validators still decide (Luhn-failing dotted digits, bad SSN areas); span map back to original text with zero-width and fullwidth characters; a spelled card gets the same token as the digits and never reaches the model. |
| Ops (Phase 4) | 7 | Prometheus text format and label escaping; /healthz, /readyz and /metrics over HTTP, with decision and batch counters and no values in the output; 503 on readyz and on API calls once sealed while healthz stays 200; 16 concurrent signed requests give one token for one card and a ledger that verifies; Dockerfile pinned by digest and non-root; Kubernetes manifest restricted, non-root, read-only, all capabilities dropped, NetworkPolicy, one replica (parsed with PyYAML when present); `fips-status` reports and does not claim validation. |
| AI firewall (Phase 3) | 24 | Every type replaced with a typed surface, secrets never stored; token reuse across formats, idempotent on tokenized text, per tenant, off switch; FF1 and last-4 hint surfaces; made-up and foreign tokens ignored; the sweep; the upstream never sees a raw value in content parts, tool results or tool-call arguments; reveal follows policy (last4, full, deny, not asked); per-class reveal; raw value from the model tokenized; streaming refused; every detokenize linked to an allow decision; the 8 injection attacks; injected oversize answer reveals nothing; tool guard (allowed, wrong purpose, wrong role, egress tool, unknown tool, max records, no-token tools); `tools` and `reveal` policy parsing; the signed `tool` field; masking; edited or missing pinned config fails closed; RAG index holds tokens, retrieval by token, ingest logged; HTTP gateway endpoints and 401s for replayed, edited (purpose, reveal flag), stale and unsigned requests; a 60-document eval with 0 standard-form leaks. |

## Latency (Phase 2 run, measured on this machine)

These are the Phase 2 numbers, kept for the record. The Phase 4 before-and-after is at the top of this file.

Hardware: Intel Core i5-9300H laptop, 8 GB RAM, SSD, Windows 11, Python 3.13.2.
`python -m huddlekey bench -n 1000`: 1,000 test PANs per operation, single thread. Unseal is timed over 50 runs. The policy lines time 1,000 signed single-record requests each.

Ledger fsync on (default):

```
  unseal 3-of-5        n=50    p50=  1.219 ms  p95=  1.334 ms  p99= 23.474 ms  mean=  1.676 ms   (check shares, interpolate, open keyring)
  unseal + open        n=50    p50= 16.096 ms  p95= 17.420 ms  p99= 17.835 ms  mean= 16.256 ms   (plus open vault and ledger, log the unseal)
  tokenize vault       n=1000  p50=  6.375 ms  p95=  7.644 ms  p99= 16.623 ms  mean=  6.211 ms
  detokenize vault     n=1000  p50=  3.376 ms  p95=  3.971 ms  p99= 19.322 ms  mean=  3.876 ms
  tokenize ff1         n=1000  p50=  3.405 ms  p95=  4.056 ms  p99=  5.819 ms  mean=  3.182 ms
  detokenize ff1       n=1000  p50=  3.450 ms  p95=  3.942 ms  p99=  5.763 ms  mean=  3.538 ms
  throughput (all ops, single thread, incl. ledger append): 238 ops/s
  ledger verify       entries=4052  ok=True  89.0 ms
  inclusion proof     tree=4052  hashes=12  bytes=384  verify=15.5 us
  consistency proof   2026->4052  hashes=12  bytes=384  verify=28.2 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 22.9 ms
  policy decide        n=1000  p50=  0.053 ms  p95=  0.072 ms  p99=  0.127 ms  mean=  0.055 ms   (auth, replay, rules, rate; no ledger write)
  policy decision      n=1000  p50=  3.341 ms  p95=  3.658 ms  p99= 19.337 ms  mean=  3.812 ms   (same, plus the KHIPU append)
  policy decisions allowed: 2000/2000
```

Ledger fsync off (`--no-fsync`; SQLite commits keep their default durability):

```
  unseal 3-of-5        n=50    p50=  1.203 ms  p95=  1.339 ms  p99= 23.911 ms  mean=  1.669 ms   (check shares, interpolate, open keyring)
  unseal + open        n=50    p50= 14.923 ms  p95= 16.068 ms  p99= 16.894 ms  mean= 15.018 ms   (plus open vault and ledger, log the unseal)
  tokenize vault       n=1000  p50=  3.820 ms  p95=  4.137 ms  p99=  6.559 ms  mean=  3.979 ms
  detokenize vault     n=1000  p50=  0.177 ms  p95=  0.189 ms  p99=  0.235 ms  mean=  0.179 ms
  tokenize ff1         n=1000  p50=  0.410 ms  p95=  0.487 ms  p99=  0.703 ms  mean=  0.420 ms
  detokenize ff1       n=1000  p50=  0.309 ms  p95=  0.402 ms  p99=  0.683 ms  mean=  0.403 ms
  throughput (all ops, single thread, incl. ledger append): 803 ops/s
  ledger verify       entries=4052  ok=True  87.8 ms
  inclusion proof     tree=4052  hashes=12  bytes=384  verify=14.5 us
  consistency proof   2026->4052  hashes=12  bytes=384  verify=27.7 us  ok=True
  KEK rotation        re-wrapped 1000 DEKs to v2 in 96.3 ms
  policy decide        n=1000  p50=  0.053 ms  p95=  0.072 ms  p99=  0.106 ms  mean=  0.054 ms   (auth, replay, rules, rate; no ledger write)
  policy decision      n=1000  p50=  0.249 ms  p95=  0.278 ms  p99=  0.382 ms  mean=  0.255 ms   (same, plus the KHIPU append)
  policy decisions allowed: 2000/2000
```

How I read these numbers:

- **Unseal costs about 1.2 ms** at p50: read three shares, check commitments, interpolate 32 bytes, check the key check value, unwrap the KDK and decrypt the keyring. The p99 of about 23 ms is the first run in each batch (cold file cache and first use of the AES and Ed25519 code paths). Opening the vault and ledger and signing the unseal entry brings it to about 15 ms, and a profile shows most of that is Windows file opens, not crypto. Break-glass in the demo took about 40 ms because it also signed five queued failed attempts into the ledger, each with an fsync.
- **The policy decision itself is about 0.05 ms** p50 (signature check, replay cache, rule match, rate window). With the ledger write it is 0.25 ms p50 and 0.38 ms p99 without fsync, and 3.3 ms p50 with fsync. The fsync p99 of 19 ms is disk noise, the same tail the Phase 1 numbers showed.
- **Signing tree heads with Ed25519 added very little.** Vault detokenize without fsync moved from 0.156 ms (Phase 1) to 0.177 ms p50. Ed25519 signing is about 50 us per append in a profile.
- **Against the design targets** (p99 under 5 ms tokenize and under 10 ms detokenize, 2,000 ops/s per core): durable logging still missed them on this laptop in Phase 2. Phase 4 added group commit and moved the targets to the ones the market plan uses (tokenize p99 under 10 ms, detokenize p99 under 50 ms); see the Phase 3 vs Phase 4 table at the top of this file for which are met.
- **Numbers vary by disk.** Run `python -m huddlekey bench` on your own machine.
