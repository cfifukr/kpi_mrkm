#!/usr/bin/env python3

import sys
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Cipher import PKCS1_OAEP
import binascii


def generate_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    with open("private.pem", "wb") as f:
        f.write(private_key)
    with open("public.pem", "wb") as f:
        f.write(public_key)
    print("[+] Generated private.pem and public.pem")


def encrypt_session_key():
    session_key = get_random_bytes(32)
    print("[+] Session Key:", binascii.hexlify(session_key).decode())

    try:
        with open("public.pem", "rb") as f:
            public_key = RSA.import_key(f.read())
    except FileNotFoundError:
        print("[-] public.pem not found")
        return

    cipher = PKCS1_OAEP.new(public_key)
    encrypted = cipher.encrypt(session_key)

    with open("encrypted_session.bin", "wb") as f:
        f.write(encrypted)

    print("[+] Encrypted key saved to encrypted_session.bin")


def decrypt_session_key():
    try:
        with open("private.pem", "rb") as f:
            private_key = RSA.import_key(f.read())
    except FileNotFoundError:
        print("[-] private.pem not found")
        return

    try:
        with open("encrypted_session.bin", "rb") as f:
            encrypted = f.read()
    except FileNotFoundError:
        print("[-] encrypted_session.bin not found")
        return

    cipher = PKCS1_OAEP.new(private_key)
    try:
        session_key = cipher.decrypt(encrypted)
        print("[+] Decrypted Session Key:", binascii.hexlify(session_key).decode())
    except ValueError:
        print("[-] Decryption failed")


def usage():
    print("  python rsa.py.py gen     - generate RSA keypair")
    print("  python rsa.py.py enc     - encrypt new session key")
    print("  python rsa.py.py dec     - decrypt session key")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        usage()
        sys.exit(1)

    mode = sys.argv[1].lower()

    if mode == "gen":
        generate_keys()
    elif mode == "enc":
        encrypt_session_key()
    elif mode == "dec":
        decrypt_session_key()
    else:
        usage()
