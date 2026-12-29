import json, os, re, time
from pathlib import Path
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

r = requests.post(
    "https://mb-api.abuse.ch/api/v1/",
    headers={"Auth-Key": os.environ["MB_AUTH_KEY"]},
    data={"query": "get_file_type", "file_type": "apk", "limit": "1000"},
    timeout=60,
)
r.raise_for_status()
body = r.json()
if body.get("query_status") != "ok":
    raise SystemExit(f"API error: {body.get('query_status')}")

new = {x["sha256_hash"].lower() for x in body["data"]}
new = {h for h in new if re.fullmatch(r"[0-9a-f]{64}", h)}

path = Path("db.json")
old = set(json.loads(path.read_text())["hashes"]) if path.exists() else set()
merged = old | new

if merged == old and Path("db.sig").exists():
    print("No changes")
    raise SystemExit

data = json.dumps({"version": int(time.time()), "hashes": sorted(merged)}).encode()
key = serialization.load_pem_private_key(os.environ["SIGNING_KEY"].encode(), None)
path.write_bytes(data)
Path("db.sig").write_bytes(key.sign(data, ec.ECDSA(hashes.SHA256())))
print(f"{len(merged)} hashes")
