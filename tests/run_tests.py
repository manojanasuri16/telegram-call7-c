#!/usr/bin/env python3
"""c7_dtls interop tests against `openssl s_server -dtls1_2` over UDP on localhost.

usage: run_tests.py BUILD_DIR   (BUILD_DIR holds dtls_peer and fuzz_dtls, built by build.sh)

Each case starts s_server (ECDSA P-256 cert, use_srtp SRTP_AES128_CM_SHA1_80, client cert
required, keying material export), runs tests/dtls_peer, and checks: handshake done, exported
SRTP keys == openssl's "Keying material", our app data reached the server, the server's line
reached us. The x25519 capture feeds fuzz_dtls afterwards.
"""
import os
import re
import subprocess
import sys
import threading
import time

BUILD = os.path.abspath(sys.argv[1])
PEER = os.path.join(BUILD, "dtls_peer")
FUZZ = os.path.join(BUILD, "fuzz_dtls")
WORK = os.path.join(BUILD, "work")
os.makedirs(WORK, exist_ok=True)
KEY = os.path.join(WORK, "srv.key")
CRT = os.path.join(WORK, "srv.pem")
PORT = [47100 + os.getpid() % 500]


def sh(args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", KEY, "-out", CRT, "-days", "30", "-subj", "/CN=c7test"])
FP = sh(["openssl", "x509", "-in", CRT, "-noout", "-fingerprint", "-sha256"]).strip().split("=", 1)[1]
print("server cert fingerprint", FP)


def reader(stream, sink, ev=None, pat=None):
    for line in stream:
        sink.append(line)
        if ev is not None and pat in line:
            ev.set()


def run_case(name, srv_extra=(), peer_extra=(), expect_fail=False, fp=None):
    PORT[0] += 1
    port = PORT[0]
    srv = subprocess.Popen(
        ["openssl", "s_server", "-dtls1_2", "-accept", "127.0.0.1:%d" % port, "-cert", CRT,
         "-key", KEY, "-use_srtp", "SRTP_AES128_CM_SHA1_80", "-keymatexport",
         "EXTRACTOR-dtls_srtp", "-keymatexportlen", "60", "-Verify", "1"] + list(srv_extra),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    sout = []
    accept = threading.Event()
    threading.Thread(target=reader, args=(srv.stdout, sout, accept, "ACCEPT"), daemon=True).start()
    accept.wait(5)
    t0 = time.time()
    peer = subprocess.Popen([PEER, "-p", str(port), "-f", fp or FP, "-E", "PONG-server", "-w", "12000"]
                            + (["--expect-fail"] if expect_fail else []) + list(peer_extra),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    pout = []
    for line in peer.stdout:
        pout.append(line)
        if line.startswith("HANDSHAKE OK"):
            time.sleep(0.3)
            try:
                srv.stdin.write("PONG-server\n")
                srv.stdin.flush()
            except OSError:
                pass
    peer.wait()
    dt = time.time() - t0
    time.sleep(0.3)
    srv.terminate()
    try:
        srv.wait(3)
    except subprocess.TimeoutExpired:
        srv.kill()
    ptxt, stxt = "".join(pout), "".join(sout)
    ok = peer.returncode == 0
    why = []
    if not expect_fail:
        m = re.search(r"Keying material: ([0-9A-F]+)", stxt)
        k = re.search(r"SRTP_KM ([0-9A-F]+)", ptxt)
        if not (m and k and m.group(1) == k.group(1)):
            ok = False
            why.append("SRTP keys differ (server %s, client %s)" % (m and m.group(1), k and k.group(1)))
        else:
            why.append("srtp keys match")
        if "PING-c7" not in stxt:
            ok = False
            why.append("server did not get PING-c7")
        if "SRTP Extension negotiated, profile=SRTP_AES128_CM_SHA1_80" not in stxt:
            ok = False
            why.append("no SRTP profile line from server")
    print("%-28s %s (%.1f s) %s" % (name, "PASS" if ok else "FAIL", dt, "; ".join(why)))
    for line in pout:
        if line.split(" ", 1)[0] in ("HANDSHAKE", "DROP_OUT", "DROP_IN", "REORDERED", "FINAL", "RESULT", "APP_RX"):
            print("    " + line.rstrip())
    if not ok:
        print("---- client ----\n" + ptxt + "---- server ----\n" + stxt)
    return ok


def run_webrtc_case(name, groups="", mtu=0, peer_extra=()):
    """tests/dtls_server: no HelloVerifyRequest, webrtc cipher string, checks our cert fingerprint"""
    PORT[0] += 1
    port = PORT[0]
    srv = subprocess.Popen([os.path.join(BUILD, "dtls_server"), str(port), CRT, KEY, groups, str(mtu)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    sout = []
    ready = threading.Event()
    th = threading.Thread(target=reader, args=(srv.stdout, sout, ready, "READY"), daemon=True)
    th.start()
    ready.wait(5)
    t0 = time.time()
    p = subprocess.run([PEER, "-p", str(port), "-f", FP, "-E", "PONG-server", "-w", "12000"] + list(peer_extra),
                       capture_output=True, text=True)
    dt = time.time() - t0
    try:
        srv.wait(5)
    except subprocess.TimeoutExpired:
        srv.kill()
    th.join(2)
    ptxt, stxt = p.stdout + p.stderr, "".join(sout)
    ok = p.returncode == 0
    why = []
    m = re.search(r"KM ([0-9A-F]+)", stxt)
    k = re.search(r"SRTP_KM ([0-9A-F]+)", ptxt)
    if m and k and m.group(1) == k.group(1):
        why.append("srtp keys match")
    else:
        ok = False
        why.append("SRTP keys differ")
    cf = re.search(r"CLIENT_FP (\S+)", stxt)
    of = re.search(r"CERT_FP (\S+)", ptxt)
    if cf and of and cf.group(1) == of.group(1):
        why.append("our fingerprint string == server's digest of our cert")
    else:
        ok = False
        why.append("client fingerprint mismatch")
    if "RX PING-c7" not in stxt:
        ok = False
        why.append("server did not get PING-c7")
    if "hvr=0" not in ptxt:
        ok = False
        why.append("unexpected HVR")
    print("%-28s %s (%.1f s) %s" % (name, "PASS" if ok else "FAIL", dt, "; ".join(why)))
    for line in (ptxt + stxt).splitlines():
        if line.split(" ", 1)[0] in ("HANDSHAKE", "DROP_OUT", "DROP_IN", "FINAL", "RESULT", "PROFILE", "CIPHER", "DONE"):
            print("    " + line.rstrip())
    if not ok:
        print("---- client ----\n" + ptxt + "---- server ----\n" + stxt)
    return ok


cap = os.path.join(WORK, "capture_x25519.bin")
cap2 = os.path.join(WORK, "capture_nohvr.bin")
results = [
    run_case("x25519", peer_extra=["-c", cap, "-s", "7"]),
    run_case("secp256r1", srv_extra=["-groups", "P-256"]),
    run_case("hello_verify_request", srv_extra=["-listen"]),
    run_case("frag_mtu300_loss_reorder", srv_extra=["-mtu", "300"],
             peer_extra=["-m", "300", "--drop-in", "2,5", "--drop-out", "2", "--reorder-in"]),
    run_case("hvr_loss_first_flights", srv_extra=["-listen"],
             peer_extra=["--drop-out", "1,3", "--drop-in", "3"]),
    run_case("wrong_fingerprint", expect_fail=True, fp="00:" * 31 + "00"),
    run_webrtc_case("webrtc_like_no_hvr", peer_extra=["-c", cap2, "-s", "9"]),
    run_webrtc_case("webrtc_like_p256_mtu300_loss", groups="P-256", mtu=300,
                    peer_extra=["-m", "300", "--drop-in", "3", "--drop-out", "2", "--reorder-in"]),
]

for c, sd in ((cap, "7"), (cap2, "9")):
    print("fuzz %s:" % os.path.basename(c))
    f = subprocess.run([FUZZ, c, FP, sd, "4000"], capture_output=True, text=True)
    for line in (f.stdout + f.stderr).splitlines():
        print("    " + line)
    results.append(f.returncode == 0)

print("ALL PASS" if all(results) else "SOME FAILED: %d/%d" % (results.count(False), len(results)))
sys.exit(0 if all(results) else 1)
