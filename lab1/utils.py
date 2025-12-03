import base64
import os
import shutil
import subprocess
from pathlib import Path
from fastapi import HTTPException

OPENSSL_BIN = (
    os.environ.get("OPENSSL_BIN")
    or shutil.which("openssl")
    or "/opt/homebrew/opt/openssl@3/bin/openssl"
)

STATE_DIR = Path("./state")
KEYS_DIR = STATE_DIR / "keys"
CERTS_DIR = STATE_DIR / "certs"
STATE_DIR.mkdir(exist_ok=True)
KEYS_DIR.mkdir(exist_ok=True)
CERTS_DIR.mkdir(exist_ok=True)

def run(cmd: list[str], input_bytes: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(
            cmd,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True
        )
        return proc.stdout
    except subprocess.CalledProcessError as e:
        err = e.stderr.decode(errors="ignore").strip()
        raise HTTPException(status_code=400, detail=f"OpenSSL error: {err or e}")

def ensure_openssl():
    try:
        out = run([OPENSSL_BIN, "version"]).decode().strip()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"OpenSSL not available: {e}")
    if "OpenSSL 3" not in out:
        raise HTTPException(status_code=500, detail=f"Need OpenSSL 3.x. Detected: '{out}'")

def b64decode_to_file(b64: str, path: Path):
    data = base64.b64decode(b64)
    path.write_bytes(data)
    return path

def file_to_b64(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode()

def key_paths(key_id: str) -> dict:
    from pathlib import Path
    return {
        "priv_pem": KEYS_DIR / f"{key_id}.key.pem",
        "pub_pem": KEYS_DIR / f"{key_id}.pub.pem",
        "cert_pem": CERTS_DIR / f"{key_id}.crt.pem",
        "p12": KEYS_DIR / f"{key_id}.p12"
    }
