#!/usr/bin/env python3

import sys
import os
import binascii
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_SIZE = 32
NONCE_SIZE = 16
TAG_SIZE = 16
KEY_FILE = "key.hex"


class AESGCMFileEncryptor:
    def __init__(self, key: bytes | None = None):
        self.key = key

    @staticmethod
    def generate_key() -> bytes:
        return get_random_bytes(KEY_SIZE)

    @staticmethod
    def save_key_to_file(key: bytes, path: str = KEY_FILE):
        with open(path, "w") as f:
            f.write(binascii.hexlify(key).decode("utf-8"))
        print(f"[+] AES key saved to: {path}")

    @staticmethod
    def load_key_from_file(path: str = KEY_FILE) -> bytes:
        try:
            with open(path, "r") as f:
                hex_key = f.read().strip()
            key = binascii.unhexlify(hex_key)
            if len(key) != KEY_SIZE:
                raise ValueError
            print(f"[+] Key loaded from: {path}")
            return key
        except Exception:
            print("[-] Error: Invalid or missing key file.")
            sys.exit(1)

    def encrypt_file(self, input_file: str):
        output_file = input_file + ".enc"
        try:
            with open(input_file, "rb") as f:
                plaintext = f.read()
        except FileNotFoundError:
            print(f"[-] Error: Cannot find '{input_file}'")
            return

        cipher = AES.new(self.key, AES.MODE_GCM)
        nonce = cipher.nonce
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)

        with open(output_file, "wb") as f:
            f.write(nonce + tag + ciphertext)

        print(f"[+] Encrypted: {output_file}")

    def decrypt_file(self, input_file: str):
        output_file = os.path.splitext(input_file)[0] + ".dec"
        try:
            with open(input_file, "rb") as f:
                nonce = f.read(NONCE_SIZE)
                tag = f.read(TAG_SIZE)
                ciphertext = f.read()
        except FileNotFoundError:
            print(f"[-] Error: Cannot find '{input_file}'")
            return

        if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE:
            print("[-] Error: Encrypted file format invalid.")
            return

        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        try:
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError:
            print("[-] Decryption failed: Wrong key or corrupted file.")
            return

        with open(output_file, "wb") as f:
            f.write(plaintext)

        print(f"[+] Decrypted: {output_file}")

    @staticmethod
    def print_usage():
        print("Usage:")
        print("  python script.py <file> enc")
        print("  python script.py <file> dec")


def main():
    if len(sys.argv) != 3:
        AESGCMFileEncryptor.print_usage()
        return

    input_file = sys.argv[1]
    mode = sys.argv[2].lower()

    if mode == "enc":
        key = AESGCMFileEncryptor.generate_key()
        AESGCMFileEncryptor.save_key_to_file(key)
        enc = AESGCMFileEncryptor(key)
        enc.encrypt_file(input_file)

    elif mode == "dec":
        key = AESGCMFileEncryptor.load_key_from_file()
        enc = AESGCMFileEncryptor(key)
        enc.decrypt_file(input_file)

    else:
        AESGCMFileEncryptor.print_usage()


if __name__ == "__main__":
    main()
