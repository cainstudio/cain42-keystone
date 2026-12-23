# KEYSTONE Open-Core

**A fix is only verified when an independent reference test proves it.**

KEYSTONE Open-Core is an independently implemented open-core tool that verifies code fixes with:
1. an independent reference test that **fails before** and **passes after** the fix,
2. a basic safety guard scan on guarded files (dangerous patterns: network/process/eval/file-write/exit),
3. a verifiable evidence bundle (case, summary, manifest with SHA-256 hashes).

> Provenance: independently implemented open-core product. Not the proprietary CAIN-42 KEYSTONE implementation.

## Install
```bash
python -m pip install -e .
```

## Workflow
```bash
keystone init --case case.json --title "Fix add" --reference-test "pytest -q test_ref.py" --guard-file buggy.py
keystone record-before --case case.json
# apply fix
keystone record-after --case case.json
keystone keygen --key signer.pem                 # prints the public key; keep signer.pem private
keystone bundle --case case.json --out bundle/ --key signer.pem
keystone verify bundle/ --public-key <public key from the signer>
```

## Verdict
- `VERIFIED_FIX` only when reference test failed before, passed after, and safety guard is clean.
- Otherwise `NOT_VERIFIED`.

## Limitations
- Safety guard is a pattern and syntax screen, not a security proof. It rejects some harmless code, and determined code can still get past it. Run reference tests in a sandbox.
- A signature shows who made the bundle, not that its contents are true. The signer can still record a false result.
- Does not prove fix correctness for all cases.
- Does not run FALSEWORK automatically (pair with FALSEWORK/PROOFLOOP for stronger workflow).
- No third-party audit/certification.

Apache-2.0. CAIN-42 STATUS: AGI NOT ESTABLISHED · RSI EXPERIMENTAL.

## Security fixes, 23 December 2026

**Status: fixed by CAIN, not independently verified.**

**Problem.** A fix could be VERIFIED with no guard file, a missing one, or renamed dangerous imports. Empty and forged bundles passed `verify`.

**Change.** Unscanned files now fail. Python is also checked by structure. `verify` needs a signature and a public key you trust, so **older unsigned bundles no longer verify as authentic.** **Still open:** code can still be written to get past the scan, and a signer can record a false result.

The tests in `tests/test_stage25_38.py` are CAIN's own. Passing them does not show that this package is secure.
