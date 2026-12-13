# Code and raw results: A Measurement-Informed Lifecycle Framework for Cryptographic Agility in Post-Quantum Migration

Author: Ibtihal Hussain Bin Mushaylih (King Faisal University)

This folder holds the code and the raw measurements behind experiments E1–E3 and the case study in the paper. All tables and plots in Section 4 are generated from the JSON files by `code/make_tables.py`; no number was copied by hand.

## Environment used for the paper

| Item | Version |
|---|---|
| Machine | Cloud VM, 2 virtual cores, Intel Xeon @ 2.10 GHz, Linux |
| Python | 3.13 |
| Library A | pyca/cryptography 50.0.1 (bundles OpenSSL 4.0.2), used for E1 only |
| Library B | pqcrypto 1.0.0 (PQClean reference code), used for E1 only |
| TLS stack | Python `ssl` module linked to OpenSSL 3.5.9, used for E2 and E3 |

Install: `pip install -r requirements.txt`. E2 and E3 need a Python whose `ssl` module is linked to OpenSSL 3.5 or later (check with `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`), because older versions cannot negotiate the hybrid groups or use ML-DSA certificates.

## Layout

```
code/      scripts (run them from inside this folder)
code/t/    OpenSSL configuration files that fix each endpoint's key-exchange groups (E3)
results/   the raw outputs used in the paper
```

## Scripts, in the order to run them

| Step | Script | Output | Paper |
|---|---|---|---|
| 1 | `bench_primitives.py 400` | `e1_primitives.json` | E1, Table 5 |
| 2 | `sign_variance.py` | `e1_sign_variance.json` | E1, signing-time variance (Section 4.1) |
| 3 | `make_chains.py` | `certs/`, `e2_chains.json` | X.509 chains (root, issuing CA, leaf) for six signature algorithms |
| 4 | `bench_handshake.py` | `e2_handshake.json` | E2 calibration check (Section 4.2) |
| 5 | `run_matrix.py 300` (run three times, renaming `e2_matrix.json` to `e2_matrix_run1.json`, `_run2`, `_run3`) | `e2_matrix_run*.json` | E2, 36 real TLS 1.3 handshakes (uses `tls_run.py`) |
| 6 | `run_e3.py` | `e3_negotiation.json` | E3, Table 7 (uses `hrr_test.py`) |
| 7 | `analyze.py` | `results.json` | Medians, network model, headline numbers |
| 8 | `case_study.py` | `case_study.json` | Case study, Table 8 and Figure 5 |
| 9 | `make_tables.py` | `../tables/*.tex` | LaTeX bodies of Tables 5, 6, 8 and data for Figures 4 and 5 |

Steps 7–9 reproduce `results/results.json` and `results/case_study.json` exactly from the raw files. Steps 1–6 measure again, so timings will differ on other hardware; byte counts should match, apart from 1–2 bytes of variation in the DER encoding of ECDSA signatures.

## Notes

- **Case study data are assumed.** The 14-asset university inventory in `case_study.py` (assets, data lifetimes *x*, agility levels and migration times *y*) is hypothetical. It was chosen to be typical of a university and was not collected from a real institution.
- The private keys in `certs/` are generated freshly by `make_chains.py` for testing only; they are not included here.
- The network model in `analyze.py` is two round trips (TCP and TLS), plus one round trip for each slow-start round beyond a 10-segment initial window of 1,460-byte segments (RFC 6928), plus serialization time and the measured CPU time. The campus, mobile and constrained profiles are 20 ms/100 Mbit/s, 100 ms/10 Mbit/s and 600 ms/1 Mbit/s.
