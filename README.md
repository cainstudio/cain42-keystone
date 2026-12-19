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
keystone bundle --case case.json --out bundle/
keystone verify bundle/
```

## Verdict
- `VERIFIED_FIX` only when reference test failed before, passed after, and safety guard is clean.
- Otherwise `NOT_VERIFIED`.

## Limitations
- Safety guard is pattern-based (heuristic), not a semantic security proof.
- Does not prove fix correctness for all cases.
- Does not run FALSEWORK automatically (pair with FALSEWORK/PROOFLOOP for stronger workflow).
- No third-party audit/certification.

Apache-2.0. CAIN-42 STATUS: AGI NOT ESTABLISHED · RSI EXPERIMENTAL.
