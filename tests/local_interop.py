"""Independent offline fixtures for local operations. No public service is contacted."""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import zlib

chef = Path(sys.argv[1]).resolve()


def run(name, data, **args):
    return subprocess.check_output(
        [chef, "run", "--op", name, "--args", json.dumps(args)], input=data
    )


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


# Fixed, disposable example data. Exercise compressed/non-compressed JSON.
payload = {"sample": "local" * 50}
raw = json.dumps(payload, separators=(",", ":")).encode()
key = "local-test-only"
salt = "cookie-session"
for algorithm in ("sha1", "sha256"):
    digest = getattr(hashlib, algorithm)
    derived = hmac.digest(key.encode(), salt.encode(), digest)
    for packed in (b64(raw), b"." + b64(zlib.compress(raw))):
        signed = packed + b"." + b64((1700000000).to_bytes(4, "big"))
        token = signed + b"." + b64(hmac.digest(derived, signed, digest))
        assert json.loads(run("flask_session_decode", token)) == payload
        checked = run("flask_session_verify", token, key=key, algorithm=algorithm)
        assert json.loads(checked) == {
            "payload": payload, "timestamp": 1700000000, "valid": True
        }
    signed, signature = run("flask_session_sign", raw, key=key, algorithm=algorithm).rsplit(b".", 1)
    assert hmac.compare_digest(signature, b64(hmac.digest(derived, signed, digest)))

for data in (b"OggS\x00", b"RIFF\x00\x00\x00\x00WAVEabc", b"ID3\x01"):
    for encoding, buf in (("Raw", data), ("Base64", base64.b64encode(data)), ("Hex", data.hex().encode())):
        assert run("play_media", buf, input_format=encoding) == data

report = run(
    "yara_rules", b"prefix\x00\xff\\\"\nA",
    rules="rule Binary { strings: $a={ 00 FF 5C 22 0A 41 } condition: $a }",
    show_strings=True, show_string_lengths=True, show_rule_warnings=False,
)
assert b"Pos 6, length 6, identifier $a" in report, report
assert b"[0, 255, 92, 34, 10, 65]" in report
assert not json.loads(run("dns_over_https", b"example.org"))["sent"]
preview = run("http_request", b"", url="https://example.invalid/", headers="X-Test: private-value")
assert not json.loads(preview)["sent"] and b"private-value" not in preview
print("Offline session, media, YARA and network preview fixtures passed.")

