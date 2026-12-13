"""Generate LaTeX table bodies and pgfplots data from the JSON results (no hand copying)."""
import json, os
R = json.load(open("results.json")); CS = json.load(open("case_study.json"))
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tables"); os.makedirs(OUT, exist_ok=True)

def f(v, d=1):
    return f"{v:,.{d}f}".replace(",", "{,}")
def n(v):
    return f"{v:,d}".replace(",", "{,}")

# ---- Table: primitives ----
e1 = R["e1"]["rows"]
lines = []
order = [("X25519", "OSSL"), ("ECDH P-256", "OSSL"), ("RSA-2048 (OAEP)", "OSSL"), ("ML-KEM-512", "PQC"),
         ("ML-KEM-768", "OSSL"), ("ML-KEM-768", "PQC"), ("ML-KEM-1024", "OSSL"), ("HQC-128", "PQC"),
         ("ECDSA P-256", "OSSL"), ("Ed25519", "OSSL"), ("RSA-2048 (PSS)", "OSSL"), ("RSA-3072 (PSS)", "OSSL"),
         ("ML-DSA-44", "OSSL"), ("ML-DSA-65", "OSSL"), ("ML-DSA-65", "PQC"), ("ML-DSA-87", "OSSL"),
         ("SLH-DSA-SHA2-128f", "PQC"), ("SLH-DSA-SHA2-128s", "PQC")]
for alg, be in order:
    r = next(x for x in e1 if x["alg"] == alg and x["backend"] == be)
    o = r["ops"]; ks = list(o)
    lvl = "--" if r["nist_level"] == "classical" else str(r["nist_level"])
    name = alg.replace(" (OAEP)", "").replace(" (PSS)", "")
    lib = "A" if be == "OSSL" else "B"
    if alg == "SLH-DSA-SHA2-128s" or alg == "RSA-3072 (PSS)":
        pass
    lines.append(f"{name} & {lib} & {lvl} & {n(r['pk_bytes'])} & {n(r['out_bytes'])} & "
                 f"{f(o[ks[0]]['median_us'])} & {f(o[ks[1]]['median_us'])} & {f(o[ks[2]]['median_us'])} \\\\")
    if alg == "HQC-128":
        lines.append("\\midrule")
open(f"{OUT}/tab_primitives.tex", "w").write("\n".join(lines) + "\n")

# ---- Table: handshake (two key-exchange settings x certificate algorithms) ----
e2 = R["e2"]
certs = ["ECDSA-P256", "RSA-2048", "RSA-3072", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
lab = {"ECDSA-P256": "ECDSA P-256", "RSA-2048": "RSA-2048", "RSA-3072": "RSA-3072",
       "ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87"}
glab = {"X25519": "X25519", "X25519MLKEM768": "X25519MLKEM768", "MLKEM1024": "ML-KEM-1024"}
lines = []
for g in ["X25519", "X25519MLKEM768", "MLKEM1024"]:
    for c in certs:
        r = next(x for x in e2 if x["group"] == g and x["cert"] == c)
        lines.append(f"{glab[g]} & {lab[c]} & {n(r['ch'])} & {n(r['sf'])} & {n(r['total'])} & "
                     f"{r['bytes_vs_base']:.2f} & {r['sf_segments']} & {r['extra_rtt']} & {r['cpu_ms']:.2f} & "
                     f"{f(r['t_campus_ms'])} & {f(r['t_mobile_ms'])} & {f(r['t_constrained_ms'],0)} \\\\")
    lines.append("\\midrule")
lines = lines[:-1]
open(f"{OUT}/tab_handshake.tex", "w").write("\n".join(lines) + "\n")

# ---- pgfplots: server flight bytes per certificate, three key-exchange settings ----
for g in ["X25519", "X25519MLKEM768", "MLKEM1024"]:
    pts = " ".join(f"({lab[c].replace(' ', '')},{next(x for x in e2 if x['group']==g and x['cert']==c)['sf']})" for c in certs)
    open(f"{OUT}/plot_sf_{g}.tex", "w").write(pts + "\n")

# ---- Table: case study ----
lines = []
for r in CS["rows"]:
    s = r["slack"]
    def sl(v):
        return f"$\\mathbf{{{v}}}$" if v < 0 else str(v)
    lines.append(f"{r['rank']} & {r['id']} & {r['asset']} & {r['risk_type']} & {r['x']} & {r['agility']} & {r['y']} & "
                 f"{sl(s['2030'])} & {sl(s['2035'])} & {sl(s['2040'])} & {r['start_by']} & {r['rule']} \\\\")
open(f"{OUT}/tab_case.tex", "w").write("\n".join(lines) + "\n")
pts = " ".join(f"({r['slack']['2035']},{r['id']})" for r in reversed(CS["rows"]))
open(f"{OUT}/plot_slack.tex", "w").write(pts + "\n")
open(f"{OUT}/slack_ids.tex", "w").write(",".join(r["id"] for r in reversed(CS["rows"])) + "\n")
print(open(f"{OUT}/tab_primitives.tex").read()); print(open(f"{OUT}/tab_handshake.tex").read())
print(open(f"{OUT}/tab_case.tex").read()); print(CS["late"], CS["late_if_A2"], CS["late_naive"])
print(json.dumps(R["sign_variance"], indent=0))

# full addplot lines for the server-flight figure
sty = {"X25519": "fill=gray!45, draw=gray!70!black", "X25519MLKEM768": "fill=blue!45, draw=blue!70!black",
       "MLKEM1024": "fill=orange!55, draw=orange!70!black"}
outl = []
for g in ["X25519", "X25519MLKEM768", "MLKEM1024"]:
    pts = " ".join(f"({lab[c].replace(' ', '')},{next(x for x in e2 if x['group']==g and x['cert']==c)['sf']})" for c in certs)
    outl.append(f"\\addplot[{sty[g]}] coordinates {{{pts}}};")
open(f"{OUT}/plot_sf_all.tex", "w").write("\n".join(outl) + "\n")
