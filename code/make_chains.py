"""Build root -> issuing CA -> leaf X.509 chains for each signature algorithm and
record DER sizes. Writes PEM files used by the real TLS handshake runner."""
import datetime, json, os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
GEN = {"ECDSA-P256": lambda: ec.generate_private_key(ec.SECP256R1()),
       "RSA-2048": lambda: rsa.generate_private_key(65537, 2048),
       "RSA-3072": lambda: rsa.generate_private_key(65537, 3072),
       "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
       "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
       "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate}

def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example University")])

def cert(subj, iss, pub, signer, ca, san=None):
    b = (x509.CertificateBuilder().subject_name(name(subj)).issuer_name(name(iss))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NOW).not_valid_after(NOW + datetime.timedelta(days=3650 if ca else 397))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    h = None if "MLDSA" in type(signer).__name__ else hashes.SHA256()
    return b.sign(signer, h)

out = {}
for alg, g in GEN.items():
    rk, ik, lk = g(), g(), g()
    root = cert("Example Root CA", "Example Root CA", rk.public_key(), rk, True)
    inter = cert("Example Issuing CA", "Example Root CA", ik.public_key(), rk, True)
    leaf = cert("portal.example.edu", "Example Issuing CA", lk.public_key(), ik, False, "portal.example.edu")
    d = os.path.join(HERE, "certs", alg); os.makedirs(d, exist_ok=True)
    pem = serialization.Encoding.PEM
    open(f"{d}/chain.pem", "wb").write(leaf.public_bytes(pem) + inter.public_bytes(pem))
    open(f"{d}/root.pem", "wb").write(root.public_bytes(pem))
    open(f"{d}/key.pem", "wb").write(lk.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
    der = [len(c.public_bytes(serialization.Encoding.DER)) for c in (leaf, inter, root)]
    out[alg] = {"leaf": der[0], "intermediate": der[1], "root": der[2], "sent_chain": der[0] + der[1]}
    print(alg, out[alg])
json.dump(out, open(os.path.join(HERE, "e2_chains.json"), "w"), indent=1)
