"""Run the full TLS 1.3 matrix: 6 key-exchange groups x 6 certificate algorithms."""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
N = int(sys.argv[1]) if len(sys.argv) > 1 else 200
GROUPS = ["X25519", "P-256", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768", "MLKEM1024"]
CERTS = ["ECDSA-P256", "RSA-2048", "RSA-3072", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
os.makedirs(f"{HERE}/t", exist_ok=True)
res = []
for g in GROUPS:
    cnf = f"{HERE}/t/{g}.cnf"
    open(cnf, "w").write(f"openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = {g}\n")
    for a in CERTS:
        env = dict(os.environ, OPENSSL_CONF=cnf, TLS_GROUPS=g)
        out = subprocess.run([sys.executable, "-I", f"{HERE}/tls_run.py", a, str(N)], env=env,
                             capture_output=True, text=True)
        if out.returncode:
            print("FAIL", g, a, out.stderr[-300:]); continue
        r = json.loads(out.stdout); res.append(r)
        f = r["flights"]
        print(f"{g:18s} {a:11s} CH={f[0][1]:5d} SF={f[1][1]:6d} CF={f[2][1]:3d} t={r['median_us']:.0f}us", flush=True)
json.dump(res, open(f"{HERE}/e2_matrix.json", "w"), indent=1)
