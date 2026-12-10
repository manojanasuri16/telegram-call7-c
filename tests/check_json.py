"""Checks the JSON our c7_session sent in test_session (build/pc/v7_json.txt) with Python's json
module and the field rules of tgcalls v2/Signaling.cpp: required keys and types, decimal-string
ssrc/exchangeId, parameters values are strings, keys sorted as json11 prints them."""
import json
import sys

fails = 0


def check(c, what):
    global fails
    if not c:
        print("  FAIL json: " + what)
        fails += 1


def sorted_keys(o):
    if isinstance(o, dict):
        return list(o.keys()) == sorted(o.keys()) and all(sorted_keys(v) for v in o.values())
    if isinstance(o, list):
        return all(sorted_keys(v) for v in o)
    return True


lines = [l for l in open(sys.argv[1], encoding="ascii").read().split("\n") if l]
kinds = {}
for l in lines:
    m = json.loads(l)
    t = m.get("@type")
    kinds[t] = kinds.get(t, 0) + 1
    check(sorted_keys(m), "keys sorted (json11 order): " + l[:60])
    if t == "InitialSetup":
        check(isinstance(m["ufrag"], str) and isinstance(m["pwd"], str), "ufrag/pwd strings")
        check(isinstance(m["renomination"], bool), "renomination bool")
        f = m["fingerprints"][0]
        check(f["hash"] == "sha-256" and f["setup"] == "active", "fingerprint hash/setup")
        check(len(f["fingerprint"]) == 95 and f["fingerprint"].upper() == f["fingerprint"], "RFC 4572 fingerprint")
    elif t == "Candidates":
        c = m["candidates"]
        check(len(c) == 1 and c[0]["sdpString"].startswith("candidate:") and " typ relay " in c[0]["sdpString"],
              "one relay candidate")
    elif t == "NegotiateChannels":
        check(isinstance(m["exchangeId"], str) and m["exchangeId"].isdigit(), "exchangeId decimal string")
        for c in m["contents"]:
            check(c["type"] == "audio" and c["ssrc"].isdigit(), "audio content, ssrc string")
            check(c["rtpExtensions"] == [], "no rtp extensions")
            for p in c["payloadTypes"]:
                check(p["name"] == "opus" and isinstance(p["id"], int) and p["clockrate"] == 48000, "opus pt")
                check(p["feedbackTypes"] == [], "no feedback")
                check(all(isinstance(v, str) for v in p["parameters"].values()), "parameters are strings")
    else:
        check(0, "unknown @type " + str(t))
print("json check: %d messages %s: %s" % (len(lines), sorted(kinds.items()), "FAIL" if fails else "PASS"))
sys.exit(1 if fails else 0)
