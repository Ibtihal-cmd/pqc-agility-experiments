"""University case study: apply the lifecycle framework's Inventory -> Assess -> Transition
stages to an illustrative cryptographic inventory.

Assess stage:
  x  = protection lifetime (years): how long data must stay confidential (key establishment)
       or how long a verification key must stay trustworthy (signatures; 0 for live-only auth)
  A  = agility level (A3 policy/config change, A2 library/firmware upgrade,
       A1 application code change, A0 hardware or vendor replacement)
  y  = migration time (years), derived from A (Table in paper) plus a dependency term
  z  = years until a CRQC, z = Z - 2026, Z in {2030, 2033, 2035, 2040}
  slack for confidentiality (harvest-now-decrypt-later applies):  s_C = z - (x + y)
  slack for authenticity (forgery possible only once a CRQC exists, so recorded
  traffic gives no advantage; the asset must be migrated before Z):  s_A = z - y
  assets with both functions take s = min(s_C, s_A) = s_C;  s < 0 means already exposed
  start-by year = Z - x - y (confidentiality) or Z - y (authenticity)
Priority: sort by slack (ascending), then exposure, then agility (lower first).
All asset values are illustrative assumptions for a generic university.
"""
import json

BASE_YEAR = 2026
Y_FROM_AGILITY = {"A3": 1, "A2": 2, "A1": 4, "A0": 7}
EXPOSURE_W = {"Internet": 3, "Campus": 2, "Isolated": 1}

ASSETS = [
 # id, asset, function, current, x, agility, dependency years, exposure, constrained
 ("U1", "Student information system portal", "KEX+Auth (TLS)", "ECDHE / RSA-2048 cert", 10, "A3", 0, "Internet", False),
 ("U2", "Learning management system", "KEX+Auth (TLS)", "ECDHE / RSA-2048 cert", 2, "A3", 0, "Internet", False),
 ("U3", "E-mail (mail transfer and retrieval over TLS)", "KEX (TLS)", "ECDHE / RSA-2048", 7, "A2", 1, "Internet", False),
 ("U4", "Staff remote-access VPN over IKEv2", "KEX+Auth", "DH group 14 / RSA", 10, "A2", 1, "Internet", False),
 ("U5", "Research data repository", "KEX (TLS) + key wrap", "ECDHE / RSA-OAEP wrap", 20, "A1", 1, "Campus", False),
 ("U6", "Campus health-clinic records", "KEX (TLS) + DB link", "ECDHE / RSA-2048", 25, "A1", 2, "Campus", False),
 ("U7", "Institutional root CA / PKI", "Signature (CA)", "RSA-4096", 20, "A1", 2, "Isolated", False),
 ("U8", "Signed digital diplomas and transcripts", "Signature (documents)", "RSA-2048 PDF signatures", 40, "A2", 1, "Internet", False),
 ("U9", "Enterprise Wi-Fi (EAP-TLS)", "Auth (EAP-TLS)", "RSA-2048 certs", 0, "A2", 1, "Campus", False),
 ("U10", "Building IoT (sensors, smart locks)", "KEX+Auth (TLS on microcontrollers)", "ECDHE-ECDSA P-256", 2, "A0", 1, "Campus", True),
 ("U11", "Lab software update signing", "Signature (code)", "RSA-3072", 5, "A2", 0, "Campus", False),
 ("U12", "Encrypted backup archive", "Key wrap (KEM)", "RSA-OAEP key wrap", 15, "A2", 0, "Isolated", False),
 ("U13", "Fee-payment e-services portal", "KEX+Auth (TLS)", "ECDHE / ECDSA cert", 7, "A3", 1, "Internet", False),
 ("U14", "Server administration over SSH", "KEX+Auth (SSH)", "Curve25519 / Ed25519", 3, "A3", 0, "Campus", False),
]

# Transition rules: chosen from the measured results (E1-E3) -- see paper Section 4
def transition(a):
    fn, constrained, x = a["function"], a["constrained"], a["x"]
    if constrained:
        return ("ML-KEM-512/768 key exchange; pre-shared or KEM-based authentication; "
                "replace at hardware refresh", "R4")
    if fn.startswith("Signature (documents)") or fn.startswith("Signature (CA)"):
        return ("SLH-DSA (hash-based) for long-lived signatures; dual signing during overlap", "R3")
    if fn.startswith("Signature (code)"):
        return ("ML-DSA-65 dual signature with RSA-3072 during overlap", "R3")
    if fn.startswith("Key wrap"):
        return ("re-wrap stored keys with ML-KEM-1024 (or AES key wrap under a fresh key)", "R1")
    if "KEX" in fn:
        return ("hybrid X25519MLKEM768 now (dual key share); ML-DSA-44 chain when CA ready", "R1+R2")
    return ("ML-DSA-44 certificates when the RADIUS/CA stack supports them", "R2")

rows = []
for (i, name, fn, cur, x, ag, dep, exp, con) in ASSETS:
    y = Y_FROM_AGILITY[ag] + dep
    r = {"id": i, "asset": name, "function": fn, "current": cur, "x": x, "agility": ag,
         "y": y, "exposure": exp, "constrained": con}
    conf = "KEX" in fn or "Key wrap" in fn
    r["risk_type"] = "C" if conf else "A"
    r["slack"] = {Z: (Z - BASE_YEAR) - ((x if conf else 0) + y) for Z in (2030, 2033, 2035, 2040)}
    r["start_by"] = 2035 - (x if conf else 0) - y
    r["action"], r["rule"] = transition(r)
    rows.append(r)

rows.sort(key=lambda r: (r["slack"][2035], -EXPOSURE_W[r["exposure"]], r["agility"]))
for k, r in enumerate(rows, 1):
    r["rank"] = k

late = {Z: sum(1 for r in rows if r["slack"][Z] < 0) for Z in (2030, 2033, 2035, 2040)}
naive = {Z: sum(1 for r in rows if (Z - BASE_YEAR) - (r["x"] + r["y"]) < 0) for Z in (2030, 2033, 2035, 2040)}
print(f'{"#":>2} {"id":4s} {"asset":40s} x  A  y  s30 s33 s35 s40 start')
for r in rows:
    s = r["slack"]
    print(f'{r["rank"]:2d} {r["risk_type"]} {r["id"]:4s} {r["asset"]:40s} {r["x"]:2d} {r["agility"]} {r["y"]:2d} '
          f'{s[2030]:3d} {s[2033]:3d} {s[2035]:3d} {s[2040]:3d} {r["start_by"]}')
print("assets already exposed (slack<0):", late)

# effect of raising agility: what if every asset reached at least A2 (library-level agility)?
def y_if(r, floor):
    order = ["A0", "A1", "A2", "A3"]
    a = r["agility"] if order.index(r["agility"]) >= order.index(floor) else floor
    return Y_FROM_AGILITY[a] + (r["y"] - Y_FROM_AGILITY[r["agility"]])
improved = {Z: sum(1 for r in rows if (Z - BASE_YEAR) - ((r["x"] if r["risk_type"] == "C" else 0) + y_if(r, "A2")) < 0)
            for Z in (2030, 2033, 2035, 2040)}
print("exposed if all assets raised to >= A2:", improved)
print("naive x+y rule for every asset (overcount):", naive)
json.dump({"rows": rows, "late": late, "late_if_A2": improved, "late_naive": naive, "y_from_agility": Y_FROM_AGILITY},
          open("case_study.json", "w"), indent=1)
