from pydantic import BaseModel
from typing import Literal


class SignRequest(BaseModel):
    data: str
    encoding: Literal["plain", "base64"] = "plain"


class SignResponse(BaseModel):
    signature: str
    algo: str = "RSA-PKCS1v15-SHA256"
