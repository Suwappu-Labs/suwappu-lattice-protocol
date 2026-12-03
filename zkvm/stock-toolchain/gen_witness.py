import hashlib
import json
import struct
import sys

sys.path.insert(0, "/home/user/suwappu-lattice-protocol/src")
from ltp.primitives import MLDSA

vk, sk = MLDSA.keygen()
root = hashlib.sha3_256(b"LTP v7 rehearsal STH root").digest()
seq, tree, ts = 7, 1024, 1764633600
payload = struct.pack(">QQQ", seq, tree, ts) + root
sig = MLDSA.sign(sk, payload)
assert MLDSA.verify(vk, payload, sig)
out = b"".join(struct.pack("<I", len(x)) + x for x in (vk, sig, payload))
open(sys.argv[1], "wb").write(out)
json.dump(
    {"root": root.hex(), "seq": seq, "tree": tree, "vk_sha3": hashlib.sha3_256(vk).hexdigest()},
    open(sys.argv[1] + ".json", "w"),
)
print(
    "vk",
    len(vk),
    "sig",
    len(sig),
    "payload",
    len(payload),
    "vk_sha3",
    hashlib.sha3_256(vk).hexdigest(),
)
