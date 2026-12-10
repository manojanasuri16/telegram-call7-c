# telegram-call7-c

A portable C89 implementation of the **media plane of Telegram's call library 7.0.0**: DTLS 1.2
(client, with our own self-signed certificate), SRTP for Opus audio, the 7.0.0 signalling JSON,
and a call session that ties them to the reflector and ICE code of the 2.7.7 engine.

It is the 7.0.0 part of [RetroTele](https://github.com/manojanasuri16/RetroTele), a Telegram
client for Nokia S60 3rd Edition phones. The 2.7.7 engine it builds on is
[telegram-call-engine-c](https://github.com/manojanasuri16/telegram-call-engine-c).

> Not affiliated with or endorsed by Telegram. You need your own `api_id`/`api_hash`, and the
> Telegram API terms apply to anything you build on top. The MTProto side (`phone.requestCall`,
> the DH exchange for the call key) is not part of this repo. See
> [mtproto-py22](https://github.com/manojanasuri16/mtproto-py22).

## Status (honest version)

| Part | Verified how |
|---|---|
| Voice call, both directions, with Telegram Desktop 7.2.9 over the 7.0.0 protocol | **Real calls on a Nokia N79** inside RetroTele 0.22.0 (author's test, 2026-12): clear audio both ways, DTLS handshake about 0.45 s |
| PC tests (below): DTLS 1.2 interop with OpenSSL, SRTP against libsrtp2, whole session in both call directions, fuzzing of the DTLS parser | ASan + UBSan, all pass |
| Symbian S60 3rd Edition FP2 (N79) and FP1 (N82) compile | Compiled with the owner's GCCE toolchain; no writable static data (.data/.bss empty). The FP1 build is not run on a phone |
| N82, Nokia 808, Android/iOS peers, peers that only speak 13.0.0 | **not tested** |
| Group calls, video, SCTP data channel (mute/camera state), SRTCP, DTLS resumption | not implemented |

## Layout

```
c7_dtls.*      DTLS 1.2 client (ECDHE, AES-128-GCM, use_srtp), HelloVerifyRequest, retransmission,
               self-signed P-256 client certificate (c7_cert_make), RFC 5705 key export
c7_srtp.*      SRTP AES_CM_128_HMAC_SHA1_80 (RFC 3711) protect/unprotect, replay window, ROC
c7_json.*      7.0.0 signalling JSON: InitialSetup, Candidates, NegotiateChannels (builders and parser)
c7_session.*   the call: V1 signalling framing, offer/answer, ICE through the reflector, DTLS, SRTP, Opus RTP
tests/         PC tests (see Build and test)
third_party/
  bearssl/     BearSSL v0.6 (crypto and X.509), MIT, unmodified
  call277/     the 2.7.7 engine's session, ICE, reflector, STUN, RTP and video code that c7_session uses
  callproto/   the AES/SHA helpers that call277 uses
```

Everything is plain C with **no malloc, no threads, no OS calls and no writable static data**:
you feed datagrams and a millisecond clock, and drain an output queue. The caller provides the
random seed (32 bytes or more) and the wall-clock time. `c7_session` is about 60 KB and must be
allocated on the heap. BearSSL's EC code needs a few KB of stack, so run it on a thread with a
16 KB+ stack.

## API overview

DTLS on its own (what a client needs):

```c
c7_cert cert;  c7_dtls *d = heap(sizeof *d);          /* ~24.5 KB, keep off the stack */
c7_cert_make(&cert, seed32, 32, unix_now);            /* once at start */
c7_dtls_init(d, &cert, peer_fingerprint, seed32b, 32, on_app, user);
c7_dtls_start(d, now_ms);
for (;;) {
    while ((n = c7_dtls_pop(d, buf, sizeof buf)) > 0) send_over_udp(buf, n);
    c7_dtls_input(d, pkt, len, now_ms);               /* datagram from the peer */
    c7_dtls_tick(d, now_ms);                          /* after c7_dtls_timeout(d, now) ms */
    if (d->state == C7_ST_DONE) { c7_dtls_export_srtp(d, km60); break; }
    if (d->state == C7_ST_FAILED) log(c7_dtls_strerror(d->error), d->alert_rx);
}
```

The whole call (`c7_session.h`): `c7_session_init` with the call key, `c7_session_on_udp` for
reflector datagrams, `c7_session_on_signaling` for the JSON blobs from the app's MTProto layer,
`c7_session_tick` every 20 ms or less, `c7_session_send_opus` / `c7_session_poll_opus` for audio,
and `c7_session_out_*` to send what the session queued (signalling and UDP). `c7_session_log_take`
returns a text log that never contains keys or peer addresses.

SRTP and JSON are usable on their own: `c7_srtp_init_dtls` takes the 60-byte DTLS export, and
`c7_parse_*` / `c7_build_*` in `c7_json.h` work on any 7.0.0 JSON.

## Build and test

Needs gcc, python3, OpenSSL headers and libraries (libssl, libcrypto) and libsrtp2.

```sh
sh build.sh test      # PC: builds BearSSL, runs everything under ASan/UBSan
sh build.sh pc        # PC: only build BearSSL and the test binaries
sh build.sh symbian   # S60 FP2 and FP1 static libraries (build/fp2/call7.lib, build/fp1/call7.lib)
```

`symbian` needs the Symbian SDK and toolchain (GCCE, `arm-none-symbianelf-gcc`) and the libc
shim from [RetroTLS](https://github.com/manojanasuri16/retrotls-s60). Set `SDK`, `TC` (the FP2 and
FP1 roots) and `RTLS` (the RetroTLS checkout). The toolchain itself is in the owner's
[Symbian toolchain](https://github.com/manojanasuri16/symbian-s60v3-toolchain) repo.

What `test` runs:
- `tests/run_tests.py` drives `tests/dtls_peer` against `openssl s_server -dtls1_2` (ECDSA P-256,
  `use_srtp`, keying material export) with x25519 and P-256, loss and reordering, a
  HelloVerifyRequest with lost flights, and a wrong fingerprint that must fail. It also runs
  `tests/dtls_server`, shaped like a webrtc server (client certificate required, no cookie exchange).
  Each case checks the exported SRTP keys and application data both ways.
- `tests/fuzz_dtls` replays captured server flights (generated during the test run, not stored in
  the repo), then runs 4000 mutated and 4000 garbage datagrams per capture.
- `tests/test_srtp.c`: RFC 3711 B.2/B.3 vectors, and 200 packets each way against libsrtp2, plus
  sequence wrap, replay and tamper checks.
- `tests/test_session.c`: the whole call in both directions against a simulated peer (reflector,
  a second ICE agent, OpenSSL as the DTLS server, libsrtp2 for the peer's media), including lost
  ClientHello and lost flight retransmission.
- `tests/check_json.py`: every JSON message the session sent is parsed by Python's `json`.

## Limits and notes

- Only the DTLS suite `ECDHE_ECDSA_AES128_GCM_SHA256` with `SRTP_AES128_CM_SHA1_80` is offered.
  No renegotiation, no resumption, no DTLS 1.3, no SRTP GCM profiles.
- Peer RTCP is dropped and no RTCP is sent. There is no SCTP, so no mute or camera state.
- The server certificate is checked against the fingerprint from the signalling JSON. There is no
  certificate chain check.
- The 2.7.7 code under `third_party/call277` is a snapshot from RetroTele 0.22.0. It is newer than
  the `telegram-call-engine-c` main branch (it adds AGC and has changes in the session and crypto code).

## License and third-party notices

MIT (see `LICENSE`) for the code in this repo, except:
- `third_party/bearssl`: BearSSL, Copyright (c) 2016 Thomas Pornin, MIT. Its `LICENSE.txt` is kept.
- `third_party/call277` and `third_party/callproto`: the author's own code from
  telegram-call-engine-c (MIT), copied here.

Telegram's name and protocols are used for interoperability only.
