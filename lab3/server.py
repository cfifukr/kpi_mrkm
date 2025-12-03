import uuid
from base64 import b64decode, b64encode
from typing import Dict, List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

import uvicorn   

app = FastAPI(title="Asymmetric Crypto Payment Service (Lab 3, 3B)")



SERVER_PRIVATE_KEY = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)
SERVER_PUBLIC_KEY = SERVER_PRIVATE_KEY.public_key()


def get_server_public_pem() -> str:
    pem = SERVER_PUBLIC_KEY.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("utf-8")



class UserInfo(BaseModel):
    username: str
    public_key_pem: str
    balance: float


class Transaction(BaseModel):
    tx_id: str
    payer: str
    recipient: str
    amount: float
    description: str
    status: str


USERS: Dict[str, UserInfo] = {}
TRANSACTIONS: List[Transaction] = []



class RegisterRequest(BaseModel):
    username: str
    public_key_pem: str
    initial_balance: float = 1000.0


class RegisterResponse(BaseModel):
    username: str
    balance: float


class PaymentRequest(BaseModel):
    payer: str
    recipient: str
    amount: float
    description: str
    card_token_encrypted_b64: str
    signature_b64: str


class Receipt(BaseModel):
    tx_id: str
    payer: str
    recipient: str
    amount: float
    description: str
    status: str


class PaymentResponse(BaseModel):
    receipt: Receipt
    server_signature_b64: str


class HistoryItem(BaseModel):
    tx_id: str
    payer: str
    recipient: str
    amount: float
    description: str
    status: str


# --- Helpers ---

def load_public_key_from_pem(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))


def decrypt_with_server_private(ciphertext: bytes) -> bytes:
    return SERVER_PRIVATE_KEY.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def verify_user_signature(
    username: str,
    message: bytes,
    signature_b64: str,
):
    if username not in USERS:
        raise HTTPException(status_code=400, detail="Unknown user")

    user_info = USERS[username]
    public_key = load_public_key_from_pem(user_info.public_key_pem)

    signature = b64decode(signature_b64)

    try:
        public_key.verify(
            signature,
            message,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid signature")


def sign_receipt(receipt: Receipt) -> str:
    message = (
        f"{receipt.tx_id}|{receipt.payer}|{receipt.recipient}|"
        f"{receipt.amount:.2f}|{receipt.description}|{receipt.status}"
    ).encode("utf-8")

    signature = SERVER_PRIVATE_KEY.sign(
        message,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return b64encode(signature).decode("utf-8")


def build_payment_message(
    payer: str,
    recipient: str,
    amount: float,
    description: str,
) -> bytes:
    return f"{payer}|{recipient}|{amount:.2f}|{description}".encode("utf-8")



@app.get("/server/public-key", response_model=str)
def get_server_public_key():
    return get_server_public_pem()


@app.post("/register", response_model=RegisterResponse)
def register_user(req: RegisterRequest):
    if req.username in USERS:
        raise HTTPException(status_code=400, detail="User already exists")

    USERS[req.username] = UserInfo(
        username=req.username,
        public_key_pem=req.public_key_pem,
        balance=req.initial_balance,
    )
    return RegisterResponse(username=req.username, balance=req.initial_balance)


@app.post("/pay", response_model=PaymentResponse)
def make_payment(req: PaymentRequest):
    if req.payer not in USERS:
        raise HTTPException(status_code=400, detail="Unknown payer")
    if req.recipient not in USERS:
        raise HTTPException(status_code=400, detail="Unknown recipient")

    payer_info = USERS[req.payer]
    recipient_info = USERS[req.recipient]

    if payer_info.balance < req.amount:
        raise HTTPException(status_code=400, detail="Insufficient funds")

    message = build_payment_message(
        req.payer,
        req.recipient,
        req.amount,
        req.description,
    )

    verify_user_signature(
        username=req.payer,
        message=message,
        signature_b64=req.signature_b64,
    )

    try:
        ciphertext = b64decode(req.card_token_encrypted_b64)
        decrypted_token = decrypt_with_server_private(ciphertext)
        # У реальній системі тут була б робота з платіжним шлюзом
        # print("Decrypted card token:", decrypted_token.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Cannot decrypt card token")

    payer_info.balance -= req.amount
    recipient_info.balance += req.amount

    tx = Transaction(
        tx_id=str(uuid.uuid4()),
        payer=req.payer,
        recipient=req.recipient,
        amount=req.amount,
        description=req.description,
        status="SUCCESS",
    )
    TRANSACTIONS.append(tx)

    receipt = Receipt(**tx.dict())
    server_signature_b64 = sign_receipt(receipt)

    return PaymentResponse(
        receipt=receipt,
        server_signature_b64=server_signature_b64,
    )


@app.get("/history/{username}", response_model=List[HistoryItem])
def get_history(username: str):
    if username not in USERS:
        raise HTTPException(status_code=400, detail="Unknown user")

    result = [
        HistoryItem(
            tx_id=t.tx_id,
            payer=t.payer,
            recipient=t.recipient,
            amount=t.amount,
            description=t.description,
            status=t.status,
        )
        for t in TRANSACTIONS
        if t.payer == username or t.recipient == username
    ]
    return result


@app.get("/users", response_model=List[UserInfo])
def list_users():
    return list(USERS.values())


if __name__ == "__main__":
    print("Starting server on http://127.0.0.1:8000 ...")
    uvicorn.run("server:app", host="127.0.0.1", port=8000, reload=True)