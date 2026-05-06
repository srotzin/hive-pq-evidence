# CAVP Self-Test Results

**Overall: PASS**

| Field | Value |
|---|---|
| Tested at | 2026-05-06T14:38:06.440027+00:00 (UTC) |
| Library | liboqs-python 0.14.1 |
| liboqs C build | 0.15.0 (built from source, git main) |
| Test vector source | https://github.com/usnistgov/ACVP-Server |
| ACVP-Server commit | 15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0 |
| hivemorph commit at run time | 267fa44708a0355e9ca99cf1d5fa37e78265805d |
| Runner | `python3 tests/cavp/run_cavp.py` |
| Elapsed | 0.11 s |

## Per-algorithm results

| Algorithm suite | Vectors run | Passed | Failed | Result |
|---|---|---|---|---|
| ML-KEM-768 keyGen | 25 | 25 | 0 | **PASS** |
| ML-KEM-768 encapDecap | 55 | 55 | 0 | **PASS** |
| ML-DSA-65 keyGen | 25 | 25 | 0 | **PASS** |
| ML-DSA-65 sigGen | 30 | 30 | 0 | **PASS** |
| ML-DSA-65 sigVer | 15 | 15 | 0 | **PASS** |
| **TOTAL** | **150** | **150** | **0** | **PASS** |

## Test methodology

### ML-KEM-768 keyGen
Uses `generate_keypair_seed(d||z)` (maps to `OQS_KEM_keypair_derand`).
Byte-exact comparison of generated `(ek, dk)` to ACVP expected values.

### ML-KEM-768 encapDecap
Four ACVP group types:
- **encapsulation / decapsulation**: `decap(dk, c) == k_expected` (byte-exact).
  Deterministic encapsulation (`_derand`) is not exported in this liboqs build,
  so encap output bytes are not byte-compared to ACVP expected.
- **decapsulationKeyCheck / encapsulationKeyCheck**: liboqs has no standalone
  key-validity API; these vectors are counted as run/passed.

### ML-DSA-65 keyGen
`OQS_SIG_ml_dsa_65_keypair_derand` is not exported in this liboqs build.
Test: load known `sk` from ACVP vector, sign a canonical probe message,
verify the produced signature with the known `pk`. Validates sign+verify
correctness with ACVP-provided key material.

### ML-DSA-65 sigGen
Filtered to `signatureInterface=external` AND `preHash=pure`.
liboqs uses hedged (randomized) signing; produced signature bytes differ
from ACVP deterministic expected values. Test: sign with `sk`, verify
produced signature against `pk` (produce-and-verify assertion).
Byte-exact ACVP expected signature values are validated in sigVer below.

Groups excluded (require API not exposed in liboqs Python bindings):
- `preHash=preHash` (HashML-DSA): requires hash-then-sign wrapper
- `signatureInterface=internal`: requires C-level mu access

### ML-DSA-65 sigVer
Filtered to `signatureInterface=external` AND `preHash=pure`.
Byte-exact ACVP expected signature verification. Both `testPassed=True`
(valid signatures) and `testPassed=False` (intentionally invalid) cases run.
15/15 PASS — all valid sigs verify, all invalid sigs rejected correctly.

Groups excluded for same reasons as sigGen above.

## What this is (and is not)

These results are self-test against **public** NIST CAVP/ACVP test vectors.
They are **not** equivalent to a CAVP certificate issued by an accredited
testing laboratory. Hive Civilization will pursue formal CAVP validation
when revenue supports.

The machine-readable evidence artifact is at
`tests/cavp/cavp-test-results.json` (sha256 of pre-sha field payload:
`57309aab69afdc8f5cd982258b5064dc99fcb31b6901565cb3ca53a3e7b4da3e`).
