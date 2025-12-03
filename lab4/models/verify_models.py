from pydantic import BaseModel
from typing import Literal


class VerifyRequest(BaseModel):
    data: str
    encoding: Literal["plain", "base64"] = "plain"
    signature: str


class VerifyResponse(BaseModel):
    valid: bool
    algo: str = "RSA-PKCS1v15-SHA256"
