"""Runs the five E3 negotiation cases and saves the raw client-side results to e3_negotiation.json.
Each case starts hrr_test.py as a server and as a client in separate processes, each with its
own OPENSSL_CONF file (t/*.cnf) that fixes its key-exchange group policy."""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = [
    ("Hybrid only", "srv_hyb.cnf", "Classical predicted first", "cli_pred_classical.cnf"),
    ("Hybrid only", "srv_hyb.cnf", "Hybrid predicted first", "cli_pred_hybrid.cnf"),
    ("Hybrid only", "srv_hyb.cnf", "Both shares sent", "cli_dual.cnf"),
    ("Hybrid only", "srv_hyb.cnf", "Classical only", "cli_classical_only.cnf"),
    ("Prefers hybrid, accepts X25519", "srv_permissive.cnf", "Classical only", "cli_classical_only.cnf"),
]
def env(cnf):
    e = dict(os.environ); e["OPENSSL_CONF"] = os.path.join(HERE, "t", cnf); e["TLS_GROUPS"] = cnf; return e
out, port = [], 47100
for srv_name, srv_cnf, cli_name, cli_cnf in CASES:
    port += 1
    srv = subprocess.Popen([sys.executable, os.path.join(HERE, "hrr_test.py"), "server", str(port), "ECDSA-P256"],
                           env=env(srv_cnf), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    srv.stdout.readline()  # "ready"
    cli = subprocess.run([sys.executable, os.path.join(HERE, "hrr_test.py"), "client", str(port), "ECDSA-P256"],
                         env=env(cli_cnf), capture_output=True, text=True, timeout=30)
    try: srv.wait(timeout=5)
    except subprocess.TimeoutExpired: srv.kill()
    _, srv_err = srv.communicate()
    rec = {"server_policy": srv_name, "client_policy": cli_name}
    if cli.returncode == 0:
        rec.update(json.loads(cli.stdout.strip().splitlines()[-1])); rec["outcome"] = "connected"
    else:
        rec["outcome"] = "failed"; rec["client_error"] = cli.stderr.strip().splitlines()[-1]
        rec["server_error"] = (srv_err.strip().splitlines() or [""])[-1]
    out.append(rec); print(json.dumps(rec))
json.dump({"openssl": __import__("ssl").OPENSSL_VERSION, "cases": out}, open(os.path.join(HERE, "e3_negotiation.json"), "w"), indent=1)
