from pathlib import Path
import hashlib
import hmac
import os
import subprocess
import sys

directory = Path(__file__).resolve().parent
header = b"OACTR1"

if len(sys.argv) != 2 or sys.argv[1] not in ("encrypt", "decrypt"):
    raise SystemExit("Usage: python3 audio_crypto.py encrypt|decrypt")

mode = sys.argv[1]

if mode == "encrypt":
    master = bytes.fromhex(os.environ["KEY_HEX"])
    source = directory / "openbsd-audio.raw"
    destination = directory / "openbsd-audio.raw.enc"
else:
    master = bytes.fromhex((directory / "key.hex").read_text().strip())
    source = directory / "openbsd-audio.raw.enc"
    destination = directory / "openbsd-audio.raw"

if len(master) != 128:
    raise SystemExit("Key must encode exactly 128 bytes")

enc_key = hmac.new(master, b"audio-encryption-v1", hashlib.sha256).digest()
mac_key = hmac.new(master, b"audio-authentication-v1", hashlib.sha256).digest()

def aes_ctr(data, nonce, decrypt=False):
    command = ["openssl", "enc"]
    if decrypt:
        command.append("-d")
    command += [
        "-aes-256-ctr", "-K", enc_key.hex(),
        "-iv", nonce.hex(), "-nosalt"
    ]
    return subprocess.run(
        command, input=data, stdout=subprocess.PIPE, check=True
    ).stdout

if mode == "encrypt":
    nonce = os.urandom(16)
    ciphertext = aes_ctr(source.read_bytes(), nonce)
    tag = hmac.new(mac_key, header + nonce + ciphertext, hashlib.sha256).digest()
    destination.write_bytes(header + nonce + tag + ciphertext)
    source.unlink()
else:
    data = source.read_bytes()
    prefix_size = len(header) + 16 + 32
    if len(data) < prefix_size or not data.startswith(header):
        raise SystemExit("Invalid encrypted file")

    nonce = data[len(header):len(header) + 16]
    tag = data[len(header) + 16:prefix_size]
    ciphertext = data[prefix_size:]
    expected = hmac.new(
        mac_key, header + nonce + ciphertext, hashlib.sha256
    ).digest()

    if not hmac.compare_digest(tag, expected):
        raise SystemExit("Authentication failed: wrong key or damaged file")

    destination.write_bytes(aes_ctr(ciphertext, nonce, decrypt=True))
