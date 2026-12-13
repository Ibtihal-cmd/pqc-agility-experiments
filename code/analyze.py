"""Combine E1-E3 raw results into the numbers used in the paper (results.json + printout)."""
import json, math, statistics

e1 = json.load(open("e1_primitives.json"))
var = json.load(open("e1_sign_variance.json"))
chains = json.load(open("e2_chains.json"))
runs = [json.load(open(f"e2_matrix_run{i}.json")) for i in (1, 2, 3)]

# ---- E2: bytes are deterministic; CPU time = median of the three run medians ----
mat = {}
def c_is_ecdsa(key): return key[1].startswith("ECDSA")
for r in runs[0]:
    key = (r["groups_conf"], r["cert"])
    meds = [x["median_us"] for run in runs for x in run if (x["groups_conf"], x["cert"]) == key]
    f = r["flights"]
    mat[key] = {"ch": f[0][1], "sf": f[1][1], "cf": f[2][1], "total": f[0][1] + f[1][1] + f[2][1],
                "cpu_us": statistics.median(meds), "cpu_runs": meds}
    for run in runs:   # check byte counts identical across runs
        for x in run:
            if (x["groups_conf"], x["cert"]) == key:
                # ECDSA DER signatures vary by 1-2 bytes; everything else must match exactly
                tol = 2 if c_is_ecdsa(key) else 0
                assert all(abs(y[1] - z) <= tol for y, z in zip(x["flights"][:3], [f[0][1], f[1][1], f[2][1]]))

MSS, IW = 1460, 10
def extra_rtt(nbytes):
    seg, cwnd, r = math.ceil(nbytes / MSS), IW, 0
    while seg > cwnd:
        seg -= cwnd; cwnd *= 2; r += 1
    return r

PROFILES = {"campus": {"rtt_ms": 20, "mbps": 100}, "mobile": {"rtt_ms": 100, "mbps": 10},
            "constrained": {"rtt_ms": 600, "mbps": 1}}   # last: satellite-like / low-power link
def complete_ms(m, p):
    # TCP handshake (1 RTT) + TLS 1.3 (1 RTT) + extra slow-start RTTs + serialization + CPU
    rtts = 2 + extra_rtt(m["sf"])
    ser = (m["ch"] + m["sf"] + m["cf"]) * 8 / (p["mbps"] * 1e3)   # ms
    return rtts * p["rtt_ms"] + ser + m["cpu_us"] / 1000

base = mat[("X25519", "ECDSA-P256")]
out_rows = []
for (g, c), m in mat.items():
    row = {"group": g, "cert": c, **{k: m[k] for k in ("ch", "sf", "cf", "total")},
           "cpu_ms": round(m["cpu_us"] / 1000, 2), "sf_segments": math.ceil(m["sf"] / MSS),
           "extra_rtt": extra_rtt(m["sf"]), "bytes_vs_base": round(m["total"] / base["total"], 2)}
    for pn, p in PROFILES.items():
        row[f"t_{pn}_ms"] = round(complete_ms(m, p), 1)
    out_rows.append(row)

print(f'{"group":18s} {"cert":11s} {"CH":>5s} {"SF":>6s} {"tot":>6s} {"x":>5s} seg xR cpu  campus mobile constr')
for r in out_rows:
    print(f'{r["group"]:18s} {r["cert"]:11s} {r["ch"]:5d} {r["sf"]:6d} {r["total"]:6d} {r["bytes_vs_base"]:5.2f} '
          f'{r["sf_segments"]:3d} {r["extra_rtt"]:2d} {r["cpu_ms"]:4.2f} {r["t_campus_ms"]:6.1f} '
          f'{r["t_mobile_ms"]:6.1f} {r["t_constrained_ms"]:7.1f}')

# headline numbers
def g(gr, ce): return next(r for r in out_rows if r["group"] == gr and r["cert"] == ce)
hy = g("X25519MLKEM768", "ECDSA-P256"); full = g("X25519MLKEM768", "ML-DSA-65"); b = g("X25519", "ECDSA-P256")
head = {
  "hybrid_kex_extra_bytes": hy["total"] - b["total"],
  "hybrid_kex_ratio": hy["total"] / b["total"],
  "pq_auth_extra_bytes": full["total"] - hy["total"],
  "full_pq_ratio": full["total"] / b["total"],
  "share_of_growth_from_auth": (full["total"] - hy["total"]) / (full["total"] - b["total"]),
  "campus": {k: g(*k.split("|"))["t_campus_ms"] for k in ["X25519|ECDSA-P256", "X25519MLKEM768|ECDSA-P256", "X25519MLKEM768|ML-DSA-44", "X25519MLKEM768|ML-DSA-65", "X25519MLKEM768|ML-DSA-87"]},
  "mobile": {k: g(*k.split("|"))["t_mobile_ms"] for k in ["X25519|ECDSA-P256", "X25519MLKEM768|ECDSA-P256", "X25519MLKEM768|ML-DSA-44", "X25519MLKEM768|ML-DSA-65", "X25519MLKEM768|ML-DSA-87"]},
  "constrained": {k: g(*k.split("|"))["t_constrained_ms"] for k in ["X25519|ECDSA-P256", "X25519MLKEM768|ECDSA-P256", "X25519MLKEM768|ML-DSA-44", "X25519MLKEM768|ML-DSA-65", "X25519MLKEM768|ML-DSA-87"]},
}
print(json.dumps(head, indent=1))
json.dump({"e1": e1, "sign_variance": var, "chains": chains, "e2": out_rows, "headline": head,
           "profiles": PROFILES}, open("results.json", "w"), indent=1)
