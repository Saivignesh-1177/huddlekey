# What Huddlekey does not protect against

I would rather list these than have a reviewer find them. They are grouped by the phase that introduced them; later phases change some of them, and each section says which.

## What Phase 2 does not protect against

I would rather list these than have a reviewer find them:

- **One machine deals all the shares.** `init` generates both root keys and writes all ten share files into one directory. In a real ceremony each custodian takes their file and the local copies are destroyed, and the dealing machine is trusted for that moment. Share files are not encrypted to each custodian (Vault does this with PGP keys).
- **An unsealed process holds every key.** Anyone with control of the running host while it is unsealed can detokenize and sign tree heads. Sealing limits the window; it does not remove the risk. The design doc puts the KEK in SoftHSM2 and signs checkpoints with FROST so the signing key is never whole. I deferred both: SoftHSM2 is awkward to install offline on Windows, and FROST in Python means a Rust binding. The keyring interface is narrow so either can drop in.
- **The pinned fingerprint is only as good as where it is kept.** Without `--pin`, a host-level attacker who rewrites the ledger from genesis with a new key passes local `verify`. Demo step 18 shows this on purpose. Independent witnesses (Phase 6) are the real fix.
- **A rollback of all state together is not caught locally.** Restoring an older keyring alone is caught. Restoring an older keyring, ledger and vault as one set is caught only by someone holding a later receipt or tree head.
- **The failed-attempt queue is an unsigned file.** Someone with disk access can delete it before the next unseal.
- **Break-glass expiry is a software control.** It is checked on each key use. Code running inside the process can copy keys before the window closes.
- **The gate holds every caller's HMAC key.** Compromise of the unsealed gate allows caller impersonation. Ed25519 client keys would remove that.
- **`Huddlekey.detokenize` is an in-process library call and does not go through KAUTILYA.** The CLI only reaches detokenize through the gate. A service layer would expose only the gate.
- **Time trusts the local clock.** Freshness, time windows, rate windows and break-glass expiry all use it.
- **Purpose is caller-asserted.** It is signed and logged, not verified.
- **No masking yet.** An allowed request returns full values. Partial reveal (last four digits) belongs in the policy as a rule property.
- **Single process, no concurrency control.** Two processes writing the same ledger would fork it.
- **The GF(2^8) table lookups are not constant time,** and Python cannot reliably wipe key material from memory. Both were true in Phase 1 too.
- **The tree head is not fsync'd.** It is derived from the durable log and rebuilt after a crash, as before.

## What Phase 3 does not protect against

- **Regex detection misses things.** Spelled-out numbers, dotted cards, "name at example dot com", numbers split across lines, names, addresses, dates of birth, free-text diagnoses: the eval shows 151 of 156 obfuscated values going straight through. There is no ML NER yet. This is not a DLP replacement; it is a gate for the types you configure, in the formats it knows.
- **Images, audio and files are not opened.** Base64 data and URLs are scanned as text, but a photo of a card, a scanned PDF or a base64 text file goes to the model as it is. If that matters, refuse those content parts before they reach Huddlekey.
- **A value split across fields is not put back together.** Half a card in one content part and half in the next goes through, and so do the single-token pieces in a reply's `logprobs`. A word that gives a number its meaning counts only in the same string or as the key right above it.
- **The synthetic corpus flatters the detector.** I wrote both. The numbers that mean something are the hard negatives, the obfuscated forms and the 0-leak result on configured forms, not the 1.000 recall.
- **False positives cost utility.** Random 16-digit ids that pass Luhn are tokenized as cards (5 of 624 hard negatives). That is the safer error, but a support bot that cannot read an order number is a real cost.
- **Injection can still choose within an entitlement.** It cannot change the caller, purpose, class or tool, but it can make the model mention records the caller is allowed to see that the user did not ask about. `max_records`, `reveal: last4` and rate budgets bound it. Record-level ownership ("only cards of the customer in this ticket") is not modelled.
- **The model sees structure.** A typed token says "a card was here". Token reuse also means equal values have equal tokens, so the model, the index and the provider can see that two documents mention the same card. Turn `reuse_tokens` off and RAG by value stops working.
- **Equality oracle.** Anyone allowed to call redact can confirm a guessed value by tokenizing it and comparing tokens, as with FF1. Calls are authenticated and logged, but not yet rate limited separately from detokenize.
- **The gateway signs gate requests for the caller.** It authenticates the caller's HTTP signature and then signs the KAUTILYA request with the same key from the keyring. A compromised unsealed gateway can impersonate callers, as in Phase 2.
- **CLI `ask` trusts whoever holds the shares.** It names a caller but does not need that caller's key file; the quorum that unsealed the keys is the authority there.
- **The gateway's nonce cache is in memory.** A restart within 120 s reopens the replay window for gateway HTTP requests (the KAUTILYA decisions themselves still rebuild their replay and rate state from the ledger).
- **Mangled tokens are not revealed.** If a real model rewrites a token, it stays text. That fails closed, but it costs answers.
- **Tool execution is not policy-gated, only values are.** A tool call with no tokens in it runs without a decision; deciding which tools an agent may call at all belongs to the agent runtime.
- **No streaming, one request at a time, plain HTTP on loopback.** TLS, concurrency and streaming with a hold-back buffer belong to a service layer.
- **The real-provider upstream is untested here.** `HTTPUpstream` is about 25 lines of `urllib`. The tests run it against a loopback server for failures and malformed replies, never against a real provider.

## What Phase 4 does not protect against

Two Phase 3 limits changed: the gateway now serves concurrent requests, and the obfuscation numbers in [DESIGN.md](DESIGN.md#obfuscated-values-huddlekeynormalizepy) replace the 151/156. The rest of the Phase 2 and Phase 3 lists still apply. New ones:

- **Auto mode makes the KMS a single point of unseal.** Anyone who can call Decrypt (or Transit decrypt, or use the HSM key) on the provider key and read `keyring.sealed` can unseal without a custodian. That is the point of auto mode, and it moves the control to the KMS key policy and its audit log. Use dual mode where that is not acceptable.
- **Dual mode is init-only.** Moving an existing keyring to dual control needs a new KDK and a ceremony with both quorums. I have not built that (it is extension exercise 11).
- **The Transit token is a bearer token in an environment variable,** and a PKCS#11 PIN likewise. In Kubernetes it comes from a Secret. Vault's Kubernetes auth method, so that the pod trades its service account token for a short-lived Vault token, would be better; I did not implement it.
- **No provider was tested against the live service.** See the "What was tested against what" table in [DESIGN.md](DESIGN.md#key-providers-huddlekeykmspy). The first real deployment of each one is also its first real test.
- **Metrics and health are unauthenticated and on the API port.** They carry counts and rule ids, not values, but rule ids and request rates are still information about the deployment. The NetworkPolicy limits who can reach the port; a separate metrics port would be cleaner.
- **Plain HTTP.** `serve` speaks HTTP; TLS is expected from a mesh or an ingress in front of it. Request signatures still protect integrity and replay, not confidentiality.
- **One replica.** The ledger has one writer, so the manifest pins one replica with `Recreate`, and a deploy is a short outage. Scaling out needs a different ledger design.
- **The image was never built and the manifest was never applied.** Both were checked as text. The base digest was correct when I resolved it, and needs bumping with the tag.
- **Group commit widens what a crash can lose, not what it can lie about.** A crash can now lose every operation in the batch in flight instead of one, but none of them was acknowledged. A failed fsync stops the process from writing until it is restarted, on purpose.
- **Normalization is a list of tricks, not understanding.** Numbers split across lines, a value written as a sum, base64, leetspeak in local parts, a card read out with words between the groups, and anything in a language other than English number words still go through. It runs on all text, so a scan costs about 40% more.
- **FIPS is untested.** I have described how to run on a FIPS provider and what I expect to break; I have not run it.
