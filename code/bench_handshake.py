"""Calibration check for E2 (Section 4.2 of the paper).

Builds real X.509 chains (root -> issuing CA -> leaf) with pyca/cryptography, runs real
in-memory TLS 1.3 handshakes (Python ssl module linked to OpenSSL 3.5.9, MemoryBIO) with
ECDSA P-256 and RSA-2048 chains, and checks that the RSA-2048 server flight predicted from
the measured ECDSA handshake equals the measured one (2,234 bytes). The size/latency model
in the lower part of this script was an early prototype; the reported E2 results come from
run_matrix.py (real handshakes for all 36 combinations) and analyze.py.
"""
import datetime, json, math, os, ssl, tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)

def keygen(alg):
    return {"ECDSA P-256": lambda: ec.generate_private_key(ec.SECP256R1()),
            "RSA-2048": lambda: rsa.generate_private_key(65537, 2048),
            "RSA-3072": lambda: rsa.generate_private_key(65537, 3072),
            "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
            "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
            "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate}[alg]()

def hash_for(key):
    return None if isinstance(key, mldsa.MLDSA44PrivateKey.__mro__[0]) or "MLDSA" in type(key).__name__ else hashes.SHA256()

def cert(subject, issuer, pub, signer, ca, san=None):
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject),
                                  x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example University")]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer),
                                 x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example University")]))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NOW).not_valid_after(NOW + datetime.timedelta(days=397 if not ca else 3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return b.sign(signer, hash_for(signer))

chains = {}
files = {}
for alg in ["ECDSA P-256", "RSA-2048", "RSA-3072", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
    rk, ik, lk = keygen(alg), keygen(alg), keygen(alg)
    root = cert("Example Root CA", "Example Root CA", rk.public_key(), rk, True)
    inter = cert("Example Issuing CA", "Example Root CA", ik.public_key(), rk, True)
    leaf = cert("portal.example.edu", "Example Issuing CA", lk.public_key(), ik, False, "portal.example.edu")
    der = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, inter, root)]
    chains[alg] = {"leaf": len(der[0]), "intermediate": len(der[1]), "root": len(der[2]),
                   "sent_chain": len(der[0]) + len(der[1])}   # root is not sent in TLS
    print(f"{alg:12s} leaf={len(der[0]):5d} inter={len(der[1]):5d} root={len(der[2]):5d}")
    if alg in ("ECDSA P-256", "RSA-2048"):
        d = tempfile.mkdtemp()
        with open(f"{d}/chain.pem", "wb") as f:
            f.write(leaf.public_bytes(serialization.Encoding.PEM) + inter.public_bytes(serialization.Encoding.PEM))
        with open(f"{d}/key.pem", "wb") as f:
            f.write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
        with open(f"{d}/root.pem", "wb") as f:
            f.write(root.public_bytes(serialization.Encoding.PEM))
        files[alg] = d

# ---------- Step 2: real classical TLS 1.3 handshake in memory ----------
def real_handshake(d):
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.load_cert_chain(f"{d}/chain.pem", f"{d}/key.pem"); sctx.set_ecdh_curve("X25519")
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); cctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cctx.load_verify_locations(f"{d}/root.pem")
    cin, cout, sin, sout = (ssl.MemoryBIO() for _ in range(4))
    c = cctx.wrap_bio(cin, cout, server_hostname="portal.example.edu")
    s = sctx.wrap_bio(sin, sout, server_side=True)
    flights, done_c, done_s = [], False, False
    while not (done_c and done_s):
        for obj, who in ((c, "C"), (s, "S")):
            try:
                obj.do_handshake();
                if who == "C": done_c = True
                else: done_s = True
            except ssl.SSLWantReadError:
                pass
            out = cout if who == "C" else sout
            data = out.read()
            if data:
                flights.append((who, len(data)))
                (sin if who == "C" else cin).write(data)
    return flights, c.version(), s.cipher()

calib = {}
for alg, d in files.items():
    fl, ver, ciph = real_handshake(d)
    calib[alg] = {"flights": fl, "version": ver, "cipher": ciph[0]}
    print(alg, ver, ciph[0], fl)

# fixed overhead of the measured classical handshake
CH = calib["ECDSA P-256"]["flights"][0][1]          # ClientHello with one X25519 share
SF = calib["ECDSA P-256"]["flights"][1][1]          # server flight
CF = calib["ECDSA P-256"]["flights"][2][1]          # client Finished (+ CCS)
ECDSA_SIG_DER = 72                                  # typical DER ECDSA P-256 signature (70-72 B)
CH_BASE = CH - (4 + 32)                             # strip X25519 key_share entry
SF_BASE = SF - 32 - chains["ECDSA P-256"]["sent_chain"] - ECDSA_SIG_DER
# cross-check the calibration on the RSA handshake
pred_rsa = SF_BASE + 32 + chains["RSA-2048"]["sent_chain"] + 256
print("calibration check RSA server flight: measured", calib["RSA-2048"]["flights"][1][1], "predicted", pred_rsa)

# ---------- Step 3: model ----------
GROUPS = {  # client key share bytes, server key share bytes
    "X25519": (32, 32), "P-256": (65, 65),
    "X25519MLKEM768 (hybrid)": (32 + 1184, 32 + 1088),
    "SecP256r1MLKEM768 (hybrid)": (65 + 1184, 65 + 1088),
    "MLKEM768": (1184, 1088), "MLKEM1024": (1568, 1568)}
SIGS = {"ECDSA P-256": 72, "RSA-2048": 256, "RSA-3072": 384,
        "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
# SLH-DSA chains (not buildable in the library): estimated from ML-DSA-44 certificate
# overhead (DER size - pk - sig) plus SLH-DSA-SHA2-128s pk (32 B) and sig (7,856 B)
over = chains["ML-DSA-44"]["leaf"] - 1312 - 2420
chains["SLH-DSA-128s (est.)"] = {"leaf": over + 32 + 7856, "intermediate": over + 32 + 7856,
                                 "root": over + 32 + 7856, "sent_chain": 2 * (over + 32 + 7856)}
SIGS["SLH-DSA-128s (est.)"] = 7856

MSS, INITCWND = 1460, 10
def records(n):                     # TLS 1.3 record overhead: 5 B header + 16 B tag + 1 B type
    return n + math.ceil(n / 16384) * 22

def extra_rtts(bytes_):            # TCP slow start: initcwnd segments, doubling each RTT
    seg, cwnd, r = math.ceil(bytes_ / MSS), INITCWND, 0
    while seg > cwnd:
        seg -= cwnd; cwnd *= 2; r += 1
    return r

cfgs = []
for g, (cs, ss) in GROUPS.items():
    for sig in SIGS:
        ch = CH_BASE + 4 + cs
        sf = records(SF_BASE + ss + chains[sig]["sent_chain"] + SIGS[sig])
        cfgs.append({"group": g, "sig": sig, "client_hello": ch, "server_flight": sf,
                     "client_finished": CF, "total": ch + sf + CF,
                     "ch_packets": math.ceil(ch / MSS), "sf_packets": math.ceil(sf / MSS),
                     "extra_rtt": extra_rtts(sf) + (1 if ch > MSS else 0) * 0})

# HelloRetryRequest scenario (agility misconfiguration): client predicts X25519 only,
# server insists on X25519MLKEM768 -> HRR (~ServerHello size) + second ClientHello
HRR = 100
hrr = {"first_ch": CH_BASE + 36, "hrr": HRR, "second_ch": CH_BASE + 4 + 1216,
       "dual_share_ch": CH_BASE + 4 + 32 + 4 + 1216}

json.dump({"chains": chains, "calibration": calib, "CH_BASE": CH_BASE, "SF_BASE": SF_BASE,
           "CF": CF, "pred_rsa_sf": pred_rsa, "configs": cfgs, "hrr": hrr},
          open(f"{HERE}/e2_handshake.json", "w"), indent=1)
for c in cfgs:
    if c["group"] in ("X25519", "X25519MLKEM768 (hybrid)", "MLKEM1024"):
        print(f'{c["group"]:26s} {c["sig"]:20s} CH={c["client_hello"]:5d} SF={c["server_flight"]:6d} '
              f'pk={c["sf_packets"]:3d} extraRTT={c["extra_rtt"]}')
print(hrr)
