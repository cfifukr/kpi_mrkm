import json
from base64 import b64encode, b64decode

import requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


BASE_URL = "http://127.0.0.1:8000"


def generate_rsa_keypair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key_to_pem(public_key) -> str:
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("utf-8")


def load_public_key_from_pem(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))


def build_payment_message(payer: str, recipient: str, amount: float, description: str) -> bytes:
    return f"{payer}|{recipient}|{amount:.2f}|{description}".encode("utf-8")


def sign_message(private_key, message: bytes) -> str:
    signature = private_key.sign(
        message,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return b64encode(signature).decode("utf-8")


def encrypt_for_server(server_public_pem: str, plaintext: str) -> str:
    public_key = load_public_key_from_pem(server_public_pem)
    ciphertext = public_key.encrypt(
        plaintext.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return b64encode(ciphertext).decode("utf-8")


def verify_server_signature(server_public_pem: str, receipt: dict, signature_b64: str) -> bool:
    public_key = load_public_key_from_pem(server_public_pem)

    message = (
        f"{receipt['tx_id']}|{receipt['payer']}|{receipt['recipient']}|"
        f"{receipt['amount']:.2f}|{receipt['description']}|{receipt['status']}"
    ).encode("utf-8")

    signature = b64decode(signature_b64)

    try:
        public_key.verify(
            signature,
            message,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def main():
    server_public_pem = requests.get(f"{BASE_URL}/server/public-key").json()
    print("Server public key loaded.")


    vlad_priv, vlad_pub = generate_rsa_keypair()
    vlad_pub_pem = serialize_public_key_to_pem(vlad_pub)

    shop_priv, shop_pub = generate_rsa_keypair()
    shop_pub_pem = serialize_public_key_to_pem(shop_pub)

    r1 = requests.post(
        f"{BASE_URL}/register",
        json={
            "username": "Vlad",
            "public_key_pem": vlad_pub_pem,
            "initial_balance": 1000.0,
        },
    )
    print("Register Vlad:", r1.status_code, r1.json())

    r2 = requests.post(
        f"{BASE_URL}/register",
        json={
            "username": "shop24",
            "public_key_pem": shop_pub_pem,
            "initial_balance": 0.0,
        },
    )
    print("Register shop24:", r2.status_code, r2.json())

    payer = "Vlad"
    recipient = "shop24"
    amount = 500.0
    description = "Оплата замовлення №12345"

    message = build_payment_message(payer, recipient, amount, description)
    vlad_signature_b64 = sign_message(vlad_priv, message)

    card_token = "CARD-TOKEN-1234-5678"
    card_token_encrypted_b64 = encrypt_for_server(server_public_pem, card_token)

    pay_resp = requests.post(
        f"{BASE_URL}/pay",
        json={
            "payer": payer,
            "recipient": recipient,
            "amount": amount,
            "description": description,
            "card_token_encrypted_b64": card_token_encrypted_b64,
            "signature_b64": vlad_signature_b64,
        },
    )

    print("Pay response status:", pay_resp.status_code)
    if pay_resp.status_code != 200:
        print("Error:", pay_resp.text)
        return

    pay_data = pay_resp.json()
    print("Raw pay response:", json.dumps(pay_data, indent=2, ensure_ascii=False))

    receipt = pay_data["receipt"]
    server_sig_b64 = pay_data["server_signature_b64"]

    ok = verify_server_signature(server_public_pem, receipt, server_sig_b64)
    print("Server signature valid:", ok)

    h_vlad = requests.get(f"{BASE_URL}/history/Vlad").json()
    h_shop = requests.get(f"{BASE_URL}/history/shop24").json()
    print("Vlad history:", json.dumps(h_vlad, indent=2, ensure_ascii=False))
    print("Shop24 history:", json.dumps(h_shop, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
