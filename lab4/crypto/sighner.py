import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from .key_manager import KeyManager


class Signer:
    @staticmethod
    def sign_data(message: bytes) -> str:
        private_key = KeyManager.load_private_key()

        signature = private_key.sign(
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        return base64.b64encode(signature).decode("ascii")

    @staticmethod
    def verify_signature(message: bytes, signature_b64: str) -> bool:
        public_key = KeyManager.load_public_key()

        try:
            signature = base64.b64decode(signature_b64)
        except Exception:
            return False

        try:
            public_key.verify(
                signature,
                message,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
