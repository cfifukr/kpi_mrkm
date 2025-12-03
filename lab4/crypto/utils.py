import base64
from fastapi import HTTPException


def decode_input(data: str, encoding: str) -> bytes:
    if encoding == "plain":
        return data.encode("utf-8")

    if encoding == "base64":
        try:
            return base64.b64decode(data)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid base64 input")

    raise HTTPException(status_code=400, detail="Unsupported encoding")
