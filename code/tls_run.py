"""Run one real TLS 1.3 handshake configuration in memory (Python ssl -> OpenSSL 3.5).
Key-exchange groups are fixed through OPENSSL_CONF (set by the caller).
Usage: tls_run.py <cert-alg> <n-repetitions>
Prints JSON: negotiated group, bytes per flight, median/IQR handshake CPU time."""
import json, os, ssl, statistics, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
alg, N = sys.argv[1], int(sys.argv[2])
d = os.path.join(HERE, "certs", alg)

sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.minimum_version = ssl.TLSVersion.TLSv1_3
sctx.load_cert_chain(f"{d}/chain.pem", f"{d}/key.pem")
sctx.options |= ssl.OP_NO_TICKET                      # keep flights comparable (no session tickets)
cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); cctx.minimum_version = ssl.TLSVersion.TLSv1_3
cctx.load_verify_locations(f"{d}/root.pem")

def handshake():
    cin, cout, sin, sout = (ssl.MemoryBIO() for _ in range(4))
    c = cctx.wrap_bio(cin, cout, server_hostname="portal.example.edu")
    s = sctx.wrap_bio(sin, sout, server_side=True)
    flights, done = [], {"C": False, "S": False}
    while not all(done.values()):
        progressed = False
        for obj, who, out, peer_in in ((c, "C", cout, sin), (s, "S", sout, cin)):
            if not done[who]:
                try:
                    obj.do_handshake(); done[who] = True
                except ssl.SSLWantReadError:
                    pass
            data = out.read()
            if data:
                flights.append([who, len(data)]); peer_in.write(data); progressed = True
        if not progressed and not all(done.values()):
            raise RuntimeError("handshake stalled")
    return flights, c, s

flights, c, s = handshake()
group = None
try:
    group = s.group()            # Python >= 3.15
except AttributeError:
    pass
for _ in range(10):
    handshake()
t = []
for _ in range(N):
    st = time.perf_counter_ns(); handshake(); t.append((time.perf_counter_ns() - st) / 1000)
q = statistics.quantiles(t, n=4)
print(json.dumps({"cert": alg, "groups_conf": os.environ.get("TLS_GROUPS"), "version": c.version(),
                  "cipher": c.cipher()[0], "flights": flights,
                  "median_us": statistics.median(t), "q1_us": q[0], "q3_us": q[2], "n": N}))
