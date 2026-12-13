"""Experiment E1: sizes and speed of classical vs post-quantum primitives.

Backends:
  OSSL = pyca/cryptography (bundled OpenSSL)  -> classical, ML-KEM-768/1024, ML-DSA-44/65/87
  PQC  = pqcrypto (PQClean reference code)     -> ML-KEM-512/768, HQC-128, ML-DSA-65, SLH-DSA
Each operation: warm-up, then N timed runs; we report the median and the
interquartile range in microseconds.
"""
import json, os, platform, statistics, time, sys

from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (ec, ed25519, mldsa, mlkem,
                                                       padding, rsa, x25519)
import pqcrypto.kem.ml_kem_512 as pq_k512
import pqcrypto.kem.ml_kem_768 as pq_k768
import pqcrypto.kem.hqc_128 as pq_hqc
import pqcrypto.sign.ml_dsa_65 as pq_d65
import pqcrypto.sign.slh_dsa_sha2_128s as pq_s128s
import pqcrypto.sign.slh_dsa_sha2_128f as pq_s128f

MSG = os.urandom(64)          # stands in for a TLS transcript hash input
RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
DER = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo


def timeit(fn, n):
    for _ in range(max(3, n // 20)):
        fn()
    t = []
    for _ in range(n):
        s = time.perf_counter_ns(); fn(); t.append((time.perf_counter_ns() - s) / 1000)
    q = statistics.quantiles(t, n=4)
    return {"median_us": statistics.median(t), "q1_us": q[0], "q3_us": q[2], "n": n}


rows = []

def add(name, family, kind, backend_name, level, pk, sk_or_none, out, ops):
    rows.append({"alg": name, "family": family, "kind": kind, "backend": backend_name,
                 "nist_level": level, "pk_bytes": pk, "out_bytes": out, "ops": ops})
    print(f"{name:22s} pk={pk:6d} out={out:6d} " +
          " ".join(f"{k}={v['median_us']:.1f}" for k, v in ops.items()), flush=True)

N = int(sys.argv[1]) if len(sys.argv) > 1 else 300

# ---------------- key establishment ----------------
# X25519 (ephemeral ECDH): "keygen" + "derive" mirror the KEM keygen/encaps/decaps roles
a = x25519.X25519PrivateKey.generate(); bpub = x25519.X25519PrivateKey.generate().public_key()
add("X25519", "ECDH", "kex", "OSSL", "classical", 32, None, 32, {
    "keygen": timeit(x25519.X25519PrivateKey.generate, N),
    "encaps": timeit(lambda: (x25519.X25519PrivateKey.generate(), a.exchange(bpub)), N),
    "decaps": timeit(lambda: a.exchange(bpub), N)})

p = ec.generate_private_key(ec.SECP256R1()); ppub = ec.generate_private_key(ec.SECP256R1()).public_key()
add("ECDH P-256", "ECDH", "kex", "OSSL", "classical", 65, None, 65, {
    "keygen": timeit(lambda: ec.generate_private_key(ec.SECP256R1()), N),
    "encaps": timeit(lambda: (ec.generate_private_key(ec.SECP256R1()), p.exchange(ec.ECDH(), ppub)), N),
    "decaps": timeit(lambda: p.exchange(ec.ECDH(), ppub), N)})

r = rsa.generate_private_key(65537, 2048); rpub = r.public_key()
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
ct = rpub.encrypt(os.urandom(32), oaep)
add("RSA-2048 (OAEP)", "RSA", "kex", "OSSL", "classical", 256, None, 256, {
    "keygen": timeit(lambda: rsa.generate_private_key(65537, 2048), max(30, N // 10)),
    "encaps": timeit(lambda: rpub.encrypt(os.urandom(32), oaep), N),
    "decaps": timeit(lambda: r.decrypt(ct, oaep), N)})

for cls, nm, lvl in [(mlkem.MLKEM768PrivateKey, "ML-KEM-768", 3), (mlkem.MLKEM1024PrivateKey, "ML-KEM-1024", 5)]:
    k = cls.generate(); kp = k.public_key(); ss, c = kp.encapsulate()
    assert k.decapsulate(c) == ss
    add(nm, "ML-KEM", "kex", "OSSL", lvl, len(kp.public_bytes_raw()), None, len(c), {
        "keygen": timeit(cls.generate, N), "encaps": timeit(kp.encapsulate, N),
        "decaps": timeit(lambda: k.decapsulate(c), N)})

for mod, nm, fam, lvl in [(pq_k512, "ML-KEM-512", "ML-KEM", 1), (pq_k768, "ML-KEM-768", "ML-KEM", 3),
                          (pq_hqc, "HQC-128", "HQC", 1)]:
    pk_, sk_ = mod.keygen(); c, ss = mod.encaps(pk_); assert mod.decaps(sk_, c) == ss
    add(nm, fam, "kex", "PQC", lvl, len(pk_), None, len(c), {
        "keygen": timeit(mod.keygen, N), "encaps": timeit(lambda: mod.encaps(pk_), N),
        "decaps": timeit(lambda: mod.decaps(sk_, c), N)})

# ---------------- signatures ----------------
pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
for bits in (2048, 3072):
    k = rsa.generate_private_key(65537, bits); kp = k.public_key(); s = k.sign(MSG, pss, hashes.SHA256())
    add(f"RSA-{bits} (PSS)", "RSA", "sig", "OSSL", "classical", bits // 8, None, len(s), {
        "keygen": timeit(lambda: rsa.generate_private_key(65537, bits), max(20, N // 15)),
        "sign": timeit(lambda: k.sign(MSG, pss, hashes.SHA256()), N),
        "verify": timeit(lambda: kp.verify(s, MSG, pss, hashes.SHA256()), N)})

k = ec.generate_private_key(ec.SECP256R1()); kp = k.public_key(); s = k.sign(MSG, ec.ECDSA(hashes.SHA256()))
add("ECDSA P-256", "ECDSA", "sig", "OSSL", "classical", 65, None, 64, {   # raw r||s = 64 B (DER ~70-72)
    "keygen": timeit(lambda: ec.generate_private_key(ec.SECP256R1()), N),
    "sign": timeit(lambda: k.sign(MSG, ec.ECDSA(hashes.SHA256())), N),
    "verify": timeit(lambda: kp.verify(s, MSG, ec.ECDSA(hashes.SHA256())), N)})

k = ed25519.Ed25519PrivateKey.generate(); kp = k.public_key(); s = k.sign(MSG)
add("Ed25519", "EdDSA", "sig", "OSSL", "classical", 32, None, len(s), {
    "keygen": timeit(ed25519.Ed25519PrivateKey.generate, N),
    "sign": timeit(lambda: k.sign(MSG), N), "verify": timeit(lambda: kp.verify(s, MSG), N)})

for cls, nm, lvl in [(mldsa.MLDSA44PrivateKey, "ML-DSA-44", 2), (mldsa.MLDSA65PrivateKey, "ML-DSA-65", 3),
                     (mldsa.MLDSA87PrivateKey, "ML-DSA-87", 5)]:
    k = cls.generate(); kp = k.public_key(); s = k.sign(MSG)
    add(nm, "ML-DSA", "sig", "OSSL", lvl, len(kp.public_bytes_raw()), None, len(s), {
        "keygen": timeit(cls.generate, N), "sign": timeit(lambda: k.sign(MSG), N),
        "verify": timeit(lambda: kp.verify(s, MSG), N)})

for mod, nm, lvl, n in [(pq_d65, "ML-DSA-65", 3, N), (pq_s128f, "SLH-DSA-SHA2-128f", 1, max(30, N // 10)),
                        (pq_s128s, "SLH-DSA-SHA2-128s", 1, 12)]:
    pk_, sk_ = mod.keygen(); s = mod.sign(sk_, MSG); mod.verify(pk_, MSG, s)  # raises on failure
    add(nm, "SLH-DSA" if nm.startswith("SLH") else "ML-DSA", "sig", "PQC", lvl,
        len(pk_), None, len(s), {
        "keygen": timeit(mod.keygen, n), "sign": timeit(lambda: mod.sign(sk_, MSG), n),
        "verify": timeit(lambda: mod.verify(pk_, MSG, s), max(n, 30))})

meta = {"python": platform.python_version(), "machine": platform.machine(),
        "cpu": open("/proc/cpuinfo").read().split("model name")[1].split("\n")[0].strip(": \t"),
        "openssl": backend.openssl_version_text(), "N": N}
json.dump({"meta": meta, "rows": rows}, open(os.path.join(os.path.dirname(__file__), "e1_primitives.json"), "w"), indent=1)
print(meta)
