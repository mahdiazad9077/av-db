import base64
from pathlib import Path
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP256R1())
Path("private.pem").write_bytes(key.private_bytes(
    s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
pub = key.public_key().public_bytes(
    s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
print("PUBLIC KEY (for the Android app):")
print(base64.b64encode(pub).decode())
