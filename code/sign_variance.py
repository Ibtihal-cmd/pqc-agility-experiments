"""ML-DSA signing-time variability (rejection sampling) vs ECDSA, 3000 signatures each."""
import json, os, statistics, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
res = {}
for nm, k, f in [("ECDSA P-256", ec.generate_private_key(ec.SECP256R1()), lambda k, m: k.sign(m, ec.ECDSA(hashes.SHA256()))),
                 ("ML-DSA-44", mldsa.MLDSA44PrivateKey.generate(), lambda k, m: k.sign(m)),
                 ("ML-DSA-65", mldsa.MLDSA65PrivateKey.generate(), lambda k, m: k.sign(m)),
                 ("ML-DSA-87", mldsa.MLDSA87PrivateKey.generate(), lambda k, m: k.sign(m))]:
    t = []
    for i in range(3000):
        m = os.urandom(64); s = time.perf_counter_ns(); f(k, m); t.append((time.perf_counter_ns() - s) / 1000)
    t.sort(); mu = statistics.mean(t)
    res[nm] = {"median": statistics.median(t), "mean": mu, "cv": statistics.stdev(t) / mu,
               "p99": t[int(0.99 * len(t))], "p99_over_median": t[int(0.99 * len(t))] / statistics.median(t)}
    print(nm, {k: round(v, 2) for k, v in res[nm].items()})
json.dump(res, open("e1_sign_variance.json", "w"), indent=1)
