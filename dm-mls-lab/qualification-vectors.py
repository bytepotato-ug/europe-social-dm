"""Generate the application KDF case from the published WG KEM shared secret."""
import hashlib
import hmac
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

source, nist, output = map(Path, sys.argv[1:])
def verified_file(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected digest for {path.name}")
    return json.loads(data)
wg = verified_file(source, "35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c")
acvp = verified_file(nist, "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6")
v = next(v for v in wg if (v["mode"], v["kem_id"], v["kdf_id"], v["aead_id"]) == (0, 0x647A, 1, 3))
def encryption(kdf_id, digest):
    suite = b"HPKE" + b"\x64\x7a" + kdf_id.to_bytes(2, "big") + b"\x00\x03"
    label = b"HPKE-v1" + suite
    def extract(salt, tag, data):
        return hmac.digest(salt, label + tag + data, digest)
    def expand(secret, tag, context, count):
        assert count <= hashlib.new(digest).digest_size
        return hmac.digest(secret, count.to_bytes(2, "big") + label + tag + context + b"\x01", digest)[:count]
    context = b"\x00" + extract(b"", b"psk_id_hash", b"") + extract(b"", b"info_hash", bytes.fromhex(v["info"]))
    sec = extract(bytes.fromhex(v["shared_secret"]), b"secret", b"")
    key = expand(sec, b"key", context, 32)
    nonce = expand(sec, b"base_nonce", context, 12)
    sample = v["encryptions"][0]
    ct = ChaCha20Poly1305(key).encrypt(nonce, bytes.fromhex(sample["pt"]), bytes.fromhex(sample["aad"]))
    return {"ct": ct.hex(), "aad": sample["aad"], "pt": sample["pt"]}

assert encryption(1, "sha256")["ct"] == v["encryptions"][0]["ct"]
v["sha384"] = encryption(2, "sha384")
group = next(g for g in acvp["testGroups"] if g["tgId"] == 1)
assert (group["parameterSet"], group["signatureInterface"], group["preHash"]) == ("ML-DSA-44", "external", "pure")
case = next(t for t in group["tests"] if t["tcId"] == 8)
assert case["context"] == ""
v["nist"] = {name: case[name] for name in ("message", "pk", "signature")}
output.write_text(json.dumps(v))
