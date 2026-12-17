# Contributing to Huddlekey

Thanks for looking. Small, focused changes with a test are the easiest to review. The
[good first issues](https://github.com/Saivignesh-1177/huddlekey/issues?q=is%3Aopen+label%3A%22good+first+issue%22)
are scoped so you can finish one in an evening.

## Setup

```bash
git clone https://github.com/Saivignesh-1177/huddlekey && cd huddlekey
python -m venv .venv
. .venv/bin/activate                        # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt   # cryptography is the only runtime dependency
```

Python 3.10 or newer. Everything runs offline.

## Tests

```bash
python -m unittest discover -s tests -t .   # the full suite, no network
python -m huddlekey demo                        # attack demo, exits non-zero if any check fails
python -m huddlekey eval-ai --docs 200 --runs 100
```

The optional key provider SDKs (boto3, the Azure SDKs, python-pkcs11) are only needed for the
`tests.test_kms` checks that validate request shapes against the real SDKs:

```bash
python -m pip install -r requirements-kms.txt
python -m unittest tests.test_kms -v
```

Without them those tests skip. The SoftHSM2 test runs only when `HUDDLEKEY_TEST_PKCS11_LIB` points at a
PKCS#11 library. CI runs the suite, the demo and the eval on Python 3.10 and 3.12, and the KMS shape
tests in a separate job.

## What I look for in a pull request

- One change per pull request, with a test that fails before it and passes after.
- Security behaviour stays fail-closed. If a change makes something that used to be refused succeed, say
  so in the description and explain why it is safe.
- No new runtime dependencies in the core install. Optional SDKs go in `requirements-kms.txt` and are
  imported lazily (a test checks this).
- No real data, keys, shares or tokens in code, tests or docs. Use the public test values the repo already
  uses (card-network test PANs, `example.com`, the SSA-voided SSNs).
- If you change a measured number in the README or `docs/RESULTS.md`, paste the command and its output in
  the pull request.
- Keep the docs honest: if your change closes a limit in `docs/LIMITS.md`, update it there too.

## Reporting bugs and security problems

Bugs and feature ideas go in [GitHub issues](https://github.com/Saivignesh-1177/huddlekey/issues/new/choose).
Questions and design discussion go in [Discussions](https://github.com/Saivignesh-1177/huddlekey/discussions).
Security problems go through private reporting, see [SECURITY.md](SECURITY.md).

## Code of conduct

This project follows the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

By contributing you agree that your contribution is licensed under the Apache License 2.0, the license of
this repository.
