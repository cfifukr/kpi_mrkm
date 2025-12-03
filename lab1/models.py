from pydantic import BaseModel, Field
from typing import Optional, Literal, List

class KeyGenRequest(BaseModel):
    algo: Literal["RSA", "ECDSA", "Ed25519"] = "RSA"
    keySize: int = Field(2048, ge=2048)
    curve: str = "secp256r1"
    protection: Literal["PKCS12"] = "PKCS12"
    label: str = "signing-key-01"
    subject: str = "CN=Demo User,O=Org,C=UA"
    exportCert: bool = True
    pkcs12_password: str = Field("changeit", min_length=4)

class KeyGenResponse(BaseModel):
    keyId: str
    certId: Optional[str] = None
    publicKeyPem: Optional[str] = None
    certificatePem: Optional[str] = None

class SignRequest(BaseModel):
    keyId: str
    signMode: Literal["attached", "detached"] = "attached"
    hashAlg: Literal["SHA256", "SHA384", "SHA512"] = "SHA256"
    content: str

class SignResponse(BaseModel):
    cms: str
    format: str = "application/pkcs7-signature"
    signMode: Literal["attached", "detached"]

class VerifyRequest(BaseModel):
    cms: str
    detachedContent: Optional[str] = None

class SignerInfo(BaseModel):
    subject: Optional[str] = None
    serialNumber: Optional[str] = None
    alg: Optional[str] = None
    time: Optional[str] = None
    chainValid: bool = False
    revocation: str = "unchecked"

class VerifyResponse(BaseModel):
    isValid: bool
    signers: List[SignerInfo] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
