# Huddlekey CLI reference

All commands, as `python -m huddlekey --help` lists them, with the flags I use most.

```
python -m huddlekey init                                   # 3-of-5 custody, 4-of-5 recovery; prints share paths and key fingerprint
python -m huddlekey status                                 # no shares needed
python -m huddlekey verify [--pin FP] [--receipt JSON]     # no shares needed; exit 1 on any problem, 2 if the receipt is not one

S="--share .huddlekey/custodians/custodian-1.share --share .huddlekey/custodians/custodian-3.share --share .huddlekey/custodians/custodian-5.share"
python -m huddlekey $S caller-add support-1 --role support --tenant acme    # writes .huddlekey/callers/support-1.key
python -m huddlekey $S policy-load examples/policy.json
python -m huddlekey $S tokenize 4111111111111111 --tenant acme --class pan
python -m huddlekey $S detokenize tok_... --tenant acme --caller support-1 --purpose refund
python -m huddlekey $S detokenize tok_a tok_b ... --tenant acme --caller settle-1 --purpose settlement \
    --approver-key .huddlekey/callers/risk-1.key                             # two-person rule
python -m huddlekey $S rotate
python -m huddlekey $S retire 1                            # only if no record uses v1
python -m huddlekey $S unseal                              # session: commands on stdin until "seal"
python -m huddlekey --breakglass --reason "..." --share <4 recovery shares> unseal
python -m huddlekey $S firewall-load examples/firewall.json   # pin the AI firewall config
python -m huddlekey $S redact "card 4111 1111 1111 1111" --tenant acme  # or pipe text on stdin
python -m huddlekey $S ingest notes/*.txt --tenant acme          # tokenize, then chunk into .huddlekey/rag-index.json
python -m huddlekey $S ask "Which customer has login email jdoe@example.com?" --caller care-1 \
    --purpose customer-reply --detokenize                    # offline mock model unless --upstream-url
python -m huddlekey $S gateway --port 8088 [--upstream-url URL --upstream-key-env VAR]
python -m huddlekey serve --host 0.0.0.0 --port 8088          # gateway plus /healthz, /readyz, /metrics; seals on SIGTERM
python -m huddlekey fips-status                                  # which OpenSSL cryptography loaded, FIPS provider active or not

# Phase 4 key providers (SDKs from requirements-kms.txt; Transit needs none)
python -m huddlekey --kms vault-transit --kms-key huddlekey-kdk --kms-addr https://bao.internal:8200 init --kms-mode auto
python -m huddlekey --kms vault-transit --kms-key huddlekey-kdk status          # auto mode: no shares
python -m huddlekey --kms aws-kms --kms-key alias/huddlekey init --kms-mode dual  # shares AND the KMS for every unseal
python -m huddlekey $S --kms azure-kv --kms-key https://v.vault.azure.net/keys/huddlekey kms-enroll   # add auto to an existing keyring
python -m huddlekey demo
python -m huddlekey bench -n 1000 [--no-fsync] [--threads 4 16]
python -m huddlekey eval-ai [--docs 400] [--seed 1177] [--runs 200] [--json report.json]
```

`HUDDLEKEY_SHARES` (paths joined with the OS path separator) works instead of repeated `--share`. `HUDDLEKEY_KMS`, `HUDDLEKEY_KMS_KEY`, `VAULT_ADDR` or `BAO_ADDR`, `VAULT_TOKEN`, `HUDDLEKEY_PKCS11_LIB`, `HUDDLEKEY_PKCS11_TOKEN` and `HUDDLEKEY_PKCS11_PIN` work instead of the KMS flags; tokens and PINs are read only from the environment. Detokenize exits 0 on allow, 3 on deny. State goes to `./.huddlekey/`, or to `$HUDDLEKEY_HOME` or `--home` if set.

After the rename from BULLA, for one release: each old `BULLA_*` variable is accepted with a warning, `./.bulla/` is used with a warning when `./.huddlekey/` does not exist, `python -m bulla` runs with a deprecation notice, the gateway accepts `X-Bulla-*` request headers, and chat responses carry the firewall summary under both `huddlekey` and `bulla`.

### AI firewall latency

See the `eval-ai` latency block in [RESULTS.md](RESULTS.md). In short (Phase 3): about 0.6 ms to redact 1 KB and 7 ms for 10 KB when the values already have tokens; minting new tokens cost about 33 ms for a fresh 1 KB prompt with fsync. Phase 4 commits a prompt's new tokens together. The only Phase 4 `eval-ai` latency output kept in RESULTS.md is the 2026-12-07 rerun, taken while other test suites were running on the same laptop: a fresh 1 KB prompt took 36 ms p50 with fsync, a fresh 10 KB prompt 122 ms, and 8 threads sustained 63 fresh 1 KB prompts per second. Run `python -m huddlekey eval-ai` for numbers on your own machine.
