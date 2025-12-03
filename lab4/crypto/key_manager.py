from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

KEYS_DIR = Path("./keys")
PRIVATE_KEY_PATH = KEYS_DIR / "sign_key.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "sign_key.pub.pem"


class KeyManager:
    @staticmethod
    def ensure_keys():
        KEYS_DIR.mkdir(exist_ok=True)

        if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists():
            return

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )

        public_key = private_key.public_key()

        PRIVATE_KEY_PATH.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        PUBLIC_KEY_PATH.write_bytes(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    @staticmethod
    def load_private_key():
        return serialization.load_pem_private_key(
            PRIVATE_KEY_PATH.read_bytes(),
            password=None,
            backend=default_backend()
        )

    @staticmethod
    def load_public_key():
        return serialization.load_pem_public_key(
            PUBLIC_KEY_PATH.read_bytes(),
            backend=default_backend()
        )
