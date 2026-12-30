import hashlib, os, time
from pathlib import Path
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
URLHAUS = "https://urlhaus-api.abuse.ch/v2/files/exports/{}/hostfile.txt"

r = requests.get(URL, timeout=120)
r.raise_for_status()
domains = {line.strip().lower().rstrip(".") for line in r.text.splitlines()}
domains = {d for d in domains if "." in d and not d.startswith("#")}
if len(domains) < 1000:
    raise SystemExit("List looks broken, not publishing")

# If URLhaus fails, still publish the phishing list.
# Do not print the exception: its URL contains the key.
try:
    h = requests.get(URLHAUS.format(os.environ["MB_AUTH_KEY"]), timeout=120)
    h.raise_for_status()
    before = len(domains)
    for line in h.text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in ("127.0.0.1", "0.0.0.0") and "." in parts[1]:
            domains.add(parts[1].lower())
    print("URLhaus added", len(domains) - before)
except Exception as e:
    print("::warning::URLhaus failed:", type(e).__name__)

# 8-byte version, then sorted 8-byte SHA-256 prefixes
prefixes = sorted({hashlib.sha256(d.encode()).digest()[:8] for d in domains})
data = int(time.time()).to_bytes(8, "big") + b"".join(prefixes)

key = serialization.load_pem_private_key(os.environ["SIGNING_KEY"].encode(), None)
out = Path("out")
out.mkdir(exist_ok=True)
(out / "domains.bin").write_bytes(data)
(out / "domains.sig").write_bytes(key.sign(data, ec.ECDSA(hashes.SHA256())))
print(len(prefixes), "domains")
