"""Experiment E3: key-share prediction and HelloRetryRequest (HRR).
Server and client run in separate processes over loopback TCP so that each side can
have its own OpenSSL group policy. The client records every flight it sends/receives
and the number of client->server->client round trips before the handshake completes.
Usage: hrr_test.py server <port> <cert> | client <port> <cert>"""
import json, os, socket, ssl, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
role, port, alg = sys.argv[1], int(sys.argv[2]), sys.argv[3]
d = os.path.join(HERE, "certs", alg)

if role == "server":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(f"{d}/chain.pem", f"{d}/key.pem"); ctx.options |= ssl.OP_NO_TICKET
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port)); ls.listen(1); print("ready", flush=True)
    conn, _ = ls.accept()
    s = ctx.wrap_socket(conn, server_side=True); s.recv(1); s.close(); sys.exit(0)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations(f"{d}/root.pem")
sock = socket.create_connection(("127.0.0.1", port)); sock.settimeout(2)
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
c = ctx.wrap_bio(inc, out, server_hostname="portal.example.edu")
sent, recv, rtts = [], [], 0
t0 = time.perf_counter()
while True:
    try:
        c.do_handshake(); done = True
    except ssl.SSLWantReadError:
        done = False
    data = out.read()
    if data:
        sock.sendall(data); sent.append(len(data))
    if done:
        break
    # wait for the server's answer to what we just sent (one round trip)
    got = b""; rtts += 1
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        got += chunk; inc.write(chunk)
        try:
            c.do_handshake(); break_now = True
        except ssl.SSLWantReadError:
            break_now = False
        pending = out.pending
        if break_now or pending:
            break
        sock.settimeout(0.05)
    sock.settimeout(2)
    recv.append(len(got))
c.write(b"x"); sock.sendall(out.read()); sock.close()
print(json.dumps({"client_groups": os.environ.get("TLS_GROUPS"), "cert": alg,
                  "sent": sent, "received": recv, "round_trips": rtts}))
