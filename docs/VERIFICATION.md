# hybrid-kem-c: Verification Plan and Traceability

Version 0.1 (draft), November 2026. Author: ion-.

This plan states how each requirement in [SRS.md](SRS.md) (System Requirements Specification) is verified. Together with [SRS.md](SRS.md) it is the project's requirements list; evidence and status are updated at each milestone review (MR).

## 1. Verification methods

| Code | Method | Meaning |
|---|---|---|
| T | Test | Run code with defined inputs and check the outputs automatically. |
| A | Analysis | Measure or calculate (benchmarks, stack and code size, memory budgets) and check the result. |
| I | Inspection | Review code, headers or documents against the requirement. |
| D | Demonstration | Run the system as a user would and observe the result. |

## 2. Test environment

- Build: CMake, `-std=c11 -Wall -Wextra -Wpedantic -Werror`; the `asan` CMake preset (Debug build type) adds AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan).
- Continuous integration: GitHub Actions ([ci.yml](../.github/workflows/ci.yml)) runs the `all` and `asan` CMake workflows on Ubuntu 26.04 with a compiler matrix (clang 22, and GCC 13, 14 and 15) on every push and pull request to `master`. It builds the pinned OpenSSL and liboqs from source, checking the OpenSSL tarball's SHA-256 and the liboqs tag commit. LeakSanitizer runs here, because Apple clang on arm64 macOS does not support it. `misra` fails the run on un-suppressed findings (`--error-exitcode=1`); `tidy` findings are reported and checked at milestone reviews.
- Pinned dependencies: liboqs (Open Quantum Safe) 0.16.0 ([S6](SOURCES.md#s6)), OpenSSL 3.5.10 ([S7](SOURCES.md#s7)), wolfSSL 5.9.4 ([S8](SOURCES.md#s8)), X-Wing draft -11 ([S1](SOURCES.md#s1)), Bitcoin Core `src/crypto/sha3.cpp` at commit `bdb8eadcdc193f398ebad83911d3297b5257e721` ([S24](SOURCES.md#s24); source of the `src/mlkem/keccak.c` port) (see [ICD.md](ICD.md) (Interface Control Document) section 6). [README.md](../README.md) records the compiler and tool versions.
- Supply-chain control: [upstream-sha3.yml](../.github/workflows/upstream-sha3.yml) runs on the 1st of every month at 06:00 UTC (Coordinated Universal Time) and on manual dispatch. It compares Bitcoin Core `src/crypto/sha3.cpp` on `master` with the same file at the pinned commit `bdb8eadcdc193f398ebad83911d3297b5257e721` and fails if they differ ([RISKS.md](RISKS.md) RK-03).
- Static analysis tool versions (cppcheck and clang-tidy) are recorded in [README.md](../README.md) at each milestone review, like the other pins.

### 2.1 Static analysis and coding-standard checks

All tools are free and open source; no paid tool or paid rule text is used. Scope, the inspection checklist and the deviation log are in [CODING-STANDARD.md](CODING-STANDARD.md).

| Check                              | Standard                                                                                                                                                   | Tool and how it runs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Used for                                                                                                 |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| MISRA C static analysis            | MISRA C:2012 with Amendments 1 and 2 ([S9](SOURCES.md#s9), [S10](SOURCES.md#s10)) (MISRA = originally the Motor Industry Software Reliability Association) | cppcheck ([S13](SOURCES.md#s13)) with its open-source MISRA add-on `misra.py`. A `misra.json` add-on file passes `--rule-texts=` the local path of MISRA's free headline file `misra_c_2012__headlines_for_cppcheck - AMD1+AMD2.txt` ([S12](SOURCES.md#s12)); run as `cppcheck --std=c11 --addon=misra.json --enable=style <in-scope files>` ([S13](SOURCES.md#s13)) through the CMake `misra` target. `--std=c11` is needed because cppcheck 2.22.0 assumes C23 by default (manual, section "C/C++ standard") | QUAL-06 (A), QUAL-07                                                                                     |
| Inspection of unchecked guidelines | Same                                                                                                                                                       | Checklist review of the guidelines the add-on does not check ([CODING-STANDARD.md](CODING-STANDARD.md) section 3)                                                                                                                                                                                                                                                                                                                                                                                              | QUAL-06 (I)                                                                                              |
| Deviation review                   | Same                                                                                                                                                       | Every deviation-log entry reviewed and approved or rejected at the milestone review ([CODING-STANDARD.md](CODING-STANDARD.md) section 4)                                                                                                                                                                                                                                                                                                                                                                       | QUAL-06 (I)                                                                                              |
| SEI CERT C checks                  | SEI (Software Engineering Institute) CERT C Coding Standard ([S15](SOURCES.md#s15))                                                                        | clang-tidy ([S14](SOURCES.md#s14)) with `--checks='-*,cert-*'` on all project C code, tests included, through the CMake `tidy` target                                                                                                                                                                                                                                                                                                                                                                          | QUAL-07; supporting check; findings fixed or noted in [CODING-STANDARD.md](CODING-STANDARD.md) section 5 |
| Dynamic checks                     | None (run-time checks)                                                                                                                                     | AddressSanitizer (ASan), LeakSanitizer and UndefinedBehaviorSanitizer (UBSan) in the `asan` CMake preset                                                                                                                                                                                                                                                                                                                                                                                                                  | SEC-04, QUAL-01                                                                                          |

Notes:

- MISRA C and SEI CERT C are different standards with different goals. MISRA C is a set of guidelines for the use of C in critical systems ([S9](SOURCES.md#s9)); SEI CERT C is a secure-coding standard of rules and recommendations ([S15](SOURCES.md#s15)). They are not equivalent, and passing one check is not conformance to the other standard.
- clang-tidy's cert-* checks cover only a small subset of CERT C: its check list ([S14](SOURCES.md#s14)) has 22 cert-*-c checks, all listed as aliases of other clang-tidy checks. The project makes no CERT C conformance claim.
- cppcheck 2.22.0's add-on covers MISRA C:2012 with Amendments 1 and 2 but checks no directives; all 17 directives are on the manual checklist. MISRA C:2025 is now the latest edition; the project does not switch to it ([SRS.md](SRS.md) section 4).
- cppcheck's manual states that the open-source MISRA checkers cover the rules only partially ([S13](SOURCES.md#s13)). Method used for the count: the cppcheck 2.22.0 `addons/misra.py` source was read on 24 Nov 2026. It has active (not commented-out) add-on checks for 130 rules, and its `getCppcheckRules()` list maps 25 more rules to cppcheck core checks, so 155 of the 158 rules in the headline file have some check. Rule 1.1, Rule 3.2 (its check call is commented out and there is no check function) and Rule 12.5 have none. A mapped check can still miss violations. The gaps are covered by inspection ([CODING-STANDARD.md](CODING-STANDARD.md) section 3) and tracked as RK-11 in [RISKS.md](RISKS.md).
- The headline file is MISRA copyright under a Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 (CC BY-NC-ND 4.0) licence ([S12](SOURCES.md#s12)). Each developer downloads it; it is not committed to this MIT-licensed repository, and its texts are not copied into these documents. The documents cite rule numbers only (QUAL-08).

## 3. Test-vector sources

- **ACVP**: the National Institute of Standards and Technology (NIST) Automated Cryptographic Validation Protocol (ACVP) ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) keyGen and encapDecap JSON (JavaScript Object Notation) files for FIPS 203 (Federal Information Processing Standard 203), from [S5](SOURCES.md#s5). Used for EDU-03 and EDU-04.
- **X-Wing -11 Appendix C**: three vectors (seed, sk, pk, eseed, ct, ss) in draft-connolly-cfrg-xwing-kem-11 ([S1](SOURCES.md#s1)). The draft marks them "TODO: replace" (they are to be replaced by vectors that reuse ML-KEM and X25519 values); they are usable for -11 and are re-checked if the pinned revision changes. Used for FR-10.
- **Cross-implementation checks**: liboqs ([S6](SOURCES.md#s6)), OpenSSL 3.5 native ML-KEM ([S7](SOURCES.md#s7)) and wolfSSL ML-KEM ([S8](SOURCES.md#s8)), used where no published vector applies (FR-04, EDU-05 to EDU-07).
- **FIPS 202 examples**: NIST example values for SHA3-256, SHA3-512, SHAKE128 and SHAKE256 ([S25](SOURCES.md#s25)), and Bitcoin Core's Keccak permutation test ([S24](SOURCES.md#s24)). Used for EDU-01 (partial).

## 4. Traceability matrix

All statuses are Planned until evidence is recorded at the milestone review.

| ID | Short title | Milestone | Method | Planned test or evidence | Status |
|---|---|---|---|---|---|
| FR-01 | liboqs ML-KEM-768 round trip | M0 | T | Round-trip test output | Verified |
| FR-02 | Shared-secret compare detects mismatch | M0 | T | Forced-mismatch test (`test_oqs_mlkem_mismatch`, decapsulates with the wrong secret key): the comparison detects that the secrets differ, and the test fails if they match; non-zero exit path checked by code review | Verified |
| FR-03 | Tampered ciphertext, implicit rejection | M0 | T | Tampered-ciphertext test: different secret, no error | Verified |
| FR-04 | liboqs and OpenSSL ML-KEM interop | M0 | T | Interop test output, both directions (`test_oqs_mlkem_interop`: liboqs to OpenSSL and OpenSSL to liboqs), tag v0.1.1 | Verified |
| FR-05 | X-Wing per draft -11 | M1 | T | Appendix C vectors (`test_hkem_vectors`) and round-trip tests (`test_hkem_roundtrip`), MR1 (17 Dec 2026, commit 47cd654) | Verified |
| FR-06 | 32 B seed keygen with SHAKE256 expansion | M1 | T | Keygen tested against all three Appendix C seed, sk and pk vectors (`test_hkem_vectors`), MR1 (commit 47cd654) | Verified |
| FR-07 | Decaps re-derives keys from seed | M1 | T | Decaps tested using only the 32 B seed (`test_hkem_roundtrip`, `test_hkem_vectors`), MR1 (commit 47cd654) | Verified |
| FR-08 | Derandomized keygen | M1 | T | Derandomized keygen verified against Appendix C vectors (`test_hkem_vectors`) and aliasing checks (`test_hkem_alias`), MR1 (commit 47cd654) | Verified |
| FR-09 | Derandomized encaps with 64 B eseed | M1 | T | Derandomized encaps with 64 B eseed matches all three Appendix C ct and ss vectors (`test_hkem_vectors`), MR1 (commit 47cd654) | Verified |
| FR-10 | Match draft Appendix C vectors | M1 | T | All three draft -11 Appendix C vectors pass (`test_hkem_vectors`, `tests/xwing_vectors.h`), MR1 (commit 47cd654) | Verified |
| FR-11 | (Optional) Board key exchange over Universal Serial Bus (USB) serial | M6 | D | Host-to-board exchange with matching secrets | Planned |
| IF-01 | API functions exposed | M1 | I | Header review of `include/hkem.h` against [ICD.md](ICD.md) section 2, MR1 (commit 47cd654) | Verified |
| IF-02 | Fixed-size buffers, static asserts | M1 | I | Header and `src/hkem.c` review: fixed-size buffers and `_Static_assert` checks for public sizes and liboqs sizes/seeds (5b6fd08), MR1 (commit 47cd654) | Verified |
| IF-03 | Distinct negative return codes | M1 | T | Distinct negative `HKEM_ERR_*` codes in `include/hkem.h`; NULL-argument tests (`test_hkem_null_args`) and X25519 error tests (`test_hkem_x25519_zero`), MR1 (commit 47cd654) | Verified |
| IF-04 | Implicit rejection; small-order ct_X rejected | M1 | T | Tampered `ct_M` implicit rejection and random `ct_X` tamper test (`test_hkem_tamper`), plus small-order `ct_X` rejection (`test_hkem_x25519_zero`), MR1 (commit 47cd654) | Verified |
| IF-05 | Byte layout and order | M1 | T | Byte layout and split offsets verified by Appendix C vectors (`test_hkem_vectors`) and `src/xwing_params.h` review, MR1 (commit 47cd654) | Verified |
| IF-06 | (Optional) Serial protocol | M6 | T | Protocol test against [ICD.md](ICD.md) section 7 | Planned |
| IF-07 | All-zero ct_X and pk_X give `HKEM_ERR_X25519` | M1 | T | Tests with 32 zero bytes for `ct_X` and `pk_X` returning `HKEM_ERR_X25519` (`test_hkem_x25519_zero`), MR1 (commit 47cd654) | Verified |
| IF-08 | `hkem_keygen_derand` with aliased `sk` and `seed` | M1 | T | Tests with `sk == seed` and overlapping buffers (`sk > seed`, `sk < seed`) matching non-aliased output (`test_hkem_alias`), MR1 (commit 47cd654) | Verified |
| SEC-01 | M0 wipes and frees | M0 | I | Code review (secret buffers released with `OQS_MEM_secure_free`, which calls `OQS_MEM_cleanse` and then frees); `asan` preset run clean: ASan and UBSan on macOS arm64 (Apple clang), LeakSanitizer on Linux (gcc) at commit c1bde98 (tag v0.1.1); GitHub Actions runs these checks from M1 | Verified |
| SEC-02 | Wipe all secrets on every path | M1 | I | Code review of every exit path in `src/hkem.c`: all local and error-path secret buffers wiped with `OPENSSL_cleanse` (5bff6b0), MR1 (commit 47cd654) | Verified |
| SEC-03 | Check every return code | M1 | I | Code review of `src/hkem.c`: every OpenSSL and liboqs return code checked, with liboqs results tested as `!= OQS_SUCCESS`, MR1 (commit 47cd654) | Verified |
| SEC-04 | Sanitizers clean | M1 | T | All 10 tests clean under `asan` workflow (ASan, UBSan with `-fno-sanitize-recover=undefined`, and LeakSanitizer on Ubuntu 24.04 GitHub Actions CI), MR1 (commit 47cd654) | Verified |
| SEC-05 | Threat model page | M1 | I | [README.md](../README.md) threat model section reviewed against draft sections 1.2, 6 and 6.1, MR1 (commit 47cd654) | Verified |
| SEC-06 | Binding stated as draft claim | M1 | I | [README.md](../README.md) binding section states binding properties as draft claims, not proven, MR1 (commit 47cd654) | Verified |
| SEC-07 | Educational code labelled | M2 | I | Educational README review | Planned |
| SEC-08 | Constant-time status recorded | M1 | I | [README.md](../README.md) constant-time status table per primitive with sources; glue-code review confirms no secret-dependent branches or indexing, MR1 (commit 47cd654) | Verified |
| SEC-09 | Approved wipe functions and lengths | M1 (M2, M6) | I | Search and review of `src/` and `include/`: no Annex K functions, `explicit_bzero`, `memset` on secrets, or `sizeof` on array parameters; secret wipes use `OPENSSL_cleanse` only (M2 and M6 reviewed at MR2 and MR6), MR1 (commit 47cd654) | Verified |
| SEC-10 | ctgrind check on `hkem_decaps` and `hkc_mlkem_decaps` per CI compiler | M2 | T | `tests/test_hkem_ct.c`, run with `cmake --workflow --preset ct` (`RelWithDebInfo`, `-O2 -g`, `HKEM_CT_TEST=ON`) under Valgrind Memcheck with `--error-exitcode=1` ([S22](SOURCES.md#s22), [S23](SOURCES.md#s23)): the 32-byte seed `sk` is marked secret, then a valid and a tampered (`ct[0] ^= 1`) `hkem_decaps` run, with `ret` and `ss` declassified after each. liboqs 0.16.0 is built with `-DOQS_ENABLE_TEST_CONSTANT_TIME=ON`, so mlkem-native declassifies public values derived from the seed (`rho`, the `sk` consistency check and `ret`). `tests/ct.supp` holds one suppression: OpenSSL's all-zero X25519 shared-secret rejection in `ossl_ecx_compute_key`, public by design. Without these, the first run reported 15008 errors from 103 contexts, all inside mlkem-native and OpenSSL and none in `hkem.c`. Passed on clang 22 and GCC 13, 14 and 15 (Ubuntu 26.04) in the CI run of 19 Dec 2026. The libraries' own side-channel resistance stays out of scope ([RISKS.md](RISKS.md) RK-13, [CONOPS.md](CONOPS.md) section 6). The `hkc_mlkem_decaps` part, with the secret `dk` marked by `VALGRIND_MAKE_MEM_UNDEFINED`, once per CI compiler, is planned for M2 | Planned |
| QUAL-01 | Strict C11 build with CMake | M0 | T | Clean build with all flags on the CI matrix (clang 22, GCC 13/14/15), run #13 at `a4b9366` | Verified |
| QUAL-02 | Versions pinned | M0 | I | [README.md](../README.md) version table at each review | Verified |
| QUAL-03 | M0 size check | M0 | T | M0 output matches FIPS 203 sizes | Verified |
| PERF-01 | Benchmark median of 1000 or more runs | M1 | A | Median of 1,000 runs after 100-run warmup (`bench/bench_hkem.c`): local Apple M2 Max, keygen 46 us, encaps 65 us, decaps 79 us, MR1 (commit 47cd654); x86-64 CI benchmark step (CMake `Release`, `-O3`, AMD EPYC 7763, Ubuntu 26.04, [run 50471990114](https://github.com/itornaza/hybrid-kem-c/actions/runs/50471990114) attempts 1 to 3), keygen/encaps/decaps in us: clang 22.1.2 54/91/108, GCC 13.4.0 49/88/105, GCC 14.3.0 49/86/104, GCC 15.2.0 49/87/105; all recorded in [README.md](../README.md) | Verified |
| PERF-02 | Benchmark context stated | M1 | I | [README.md](../README.md) Benchmarks section states CPU, OS, compiler, optimization flag (`-O3`) and library versions for the local M2 Max row, MR1 (commit 47cd654), and for the four x86-64 CI rows (AMD EPYC 7763, Ubuntu 26.04, clang 22.1.2 and GCC 13.4.0, 14.3.0 and 15.2.0, [run 50471990114](https://github.com/itornaza/hybrid-kem-c/actions/runs/50471990114)) | Verified |
| PERF-03 | Educational stack and code size | M2 | A | Stack high-water and `size` table | Planned |
| QUAL-04 | Demo under 2 minutes | M4 | D | Timed clean-checkout run | Planned |
| QUAL-05 | (Optional) RP2350-class board | M6 | A | Memory budget versus board static RAM (SRAM) | Planned |
| PERF-04 | (Optional) Board timing, stack, code size | M6 | A | Board measurement table | Planned |
| QUAL-06 | MISRA C:2012 (Amendments 1 and 2): findings fixed or deviated | M1 | A, I | `misra` target clean with `--error-exitcode=1 --inline-suppr` (c898bd1); inspection checklist reviewed for `src/hkem.c`; DV-04 and DV-05 approved at MR1 (17 Dec 2026) in [CODING-STANDARD.md](CODING-STANDARD.md) (M2 at MR2, M6 at MR6), MR1 (commit 47cd654) | Verified |
| QUAL-07 | `misra` and `tidy` targets clean; tool versions pinned | M1 | T | `misra` and `tidy` targets exit 0 on macOS and Ubuntu 24.04 CI; tool versions pinned in [README.md](../README.md) (MR1), MR1 (commit 47cd654) | Verified |
| QUAL-08 | No MISRA rule texts in the repository | M1 | I | `git ls-files` and document review confirm no MISRA headline file or rule texts in the repository, MR1 (commit 47cd654) | Verified |
| EDU-01 | FIPS 203 ML-KEM-768 with input checks | M2 | T | ACVP runs plus invalid-key tests (sections 7.2, 7.3). Keccak and FIPS 202 (partial): `tests/test_mlkem_fips202.c` (CTest `mlkem_fips202`) checks NIST FIPS 202 example values ([S25](SOURCES.md#s25)) for SHA3-256, SHA3-512, SHAKE128 and SHAKE256, with additional `abc` values computed by Python hashlib as a cross-check; compares incremental SHAKE128 absorption in two parts and squeezing in 3-byte steps with OpenSSL; and runs Bitcoin Core's Keccak permutation test ([S24](SOURCES.md#s24)). Passed in the `default` and `asan` presets in local runs on 29 Dec 2026 | Planned |
| EDU-02 | Seeded entry points | M2 | T | Seeded ACVP runs | Planned |
| EDU-03 | ACVP keyGen vectors | M2 | T | All keyGen vectors pass | Planned |
| EDU-04 | ACVP encapDecap vectors | M2 | T | All encapDecap vectors pass | Planned |
| EDU-05 | Interop with liboqs | M2 | T | Interop test, both directions | Planned |
| EDU-06 | Interop with OpenSSL 3.5 | M2 | T | Interop test, both directions | Planned |
| EDU-07 | Interop with wolfSSL | M2 | T | Interop test, both directions | Planned |
| EDU-08 | No dynamic allocation in lattice code | M2 | I | Code review; no allocator symbols in lattice objects | Planned |

Coverage: 49 of 49 [SRS.md](SRS.md) requirements traced.

## 5. Milestone reviews, MR0 to MR6 (MR6 only if M6 goes ahead)

Milestone reviews (MR) are technical reviews ([S20](SOURCES.md#s20), chapter 54), tailored to the size of this project and held at the end of each milestone. Each review also acts as a small requirements traceability audit (RTA). The last column names the nearest review in the source's technical review sequence (its Figure 54.1).

Each review checks the milestone's requirements against evidence, updates the Status column above and the risk register in [RISKS.md](RISKS.md), and re-records the version pins.

| Review | Entry criteria | Exit criteria | Nearest Wasson review |
|---|---|---|---|
| MR0 | M0 program builds; [SRS.md](SRS.md) and [ICD.md](ICD.md) drafts in the repo | FR-01 to FR-04, SEC-01, QUAL-01 to QUAL-03 verified; `asan` preset run clean (evidence for SEC-01; SEC-04 is formally verified at MR1) | SRR and SDR (System Requirements and System Design Reviews) |
| MR1 | X-Wing library and tests complete | All M1 requirements verified, including IF-08, SEC-09 and QUAL-06 to QUAL-08 for the library; Appendix C vectors pass; draft revision re-checked on the datatracker ([S1](SOURCES.md#s1)) | TRR and SVR (Test Readiness and System Verification Reviews), X-Wing library |
| MR2 | Educational ML-KEM-768 complete | All EDU requirements, SEC-07, SEC-10, PERF-03, and QUAL-06, QUAL-07 and SEC-09 (educational code) verified; three-way interop passes | TRR and SVR, educational ML-KEM-768 |
| MR3 | Tutorial lab written | Every lab command re-run from a clean checkout matches the shown output | FCA (Functional Configuration Audit) |
| MR4 | Demonstration program ready | QUAL-04 demonstrated from a clean checkout | PCA (Physical Configuration Audit) |
| MR5 | Upstream pull request opened | Review comments answered; outcome recorded | RTSR (Ready-to-Ship Review) |
| MR6 | (Optional) Board build runs, after MR2 | FR-11, IF-06, QUAL-05, PERF-04, and QUAL-06 and SEC-09 (board code, including the volatile wipe helper) verified; board measurements in [README.md](../README.md) | TRR and SVR, board build |
