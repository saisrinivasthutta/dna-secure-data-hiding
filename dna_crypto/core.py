"""
core.py
--------
Enhanced Secure Data Hiding System using DNA Encoding and Autokey Cipher
with File Encryption Support.

This module implements the complete cryptographic pipeline described in the
project synopsis:

    plaintext / file bytes
        -> ASCII values
        -> binary (8 bits per byte)
        -> DNA sequence (2 bits -> 1 nucleotide: A, C, G, T)
        -> Autokey cipher over the 4-symbol DNA alphabet
        -> XOR operation with a random key stream
        -> ciphertext (bytes) ready for storage / transmission

Decryption performs the exact reverse pipeline.

Author : (Candidate Name Placeholder)
Guide  : Mr. M Phani Kumar, Assistant Professor
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from dataclasses import dataclass, field
from typing import Tuple

# --------------------------------------------------------------------------- #
# 1. DNA ENCODING TABLES
# --------------------------------------------------------------------------- #

# 2-bit chunk -> nucleotide, as specified in the synopsis (Step 3)
BIN_TO_BASE = {"00": "A", "01": "C", "10": "G", "11": "T"}
BASE_TO_BIN = {v: k for k, v in BIN_TO_BASE.items()}

# Numeric value of each base, used for modular arithmetic in the Autokey step
BASE_TO_VAL = {"A": 0, "C": 1, "G": 2, "T": 3}
VAL_TO_BASE = {v: k for k, v in BASE_TO_VAL.items()}

DNA_ALPHABET = "ACGT"


# --------------------------------------------------------------------------- #
# 2. ASCII / BINARY / DNA CONVERSION UTILITIES
# --------------------------------------------------------------------------- #

def bytes_to_bits(data: bytes) -> str:
    """Convert a bytes object into a string of '0'/'1' characters (8 bits/byte)."""
    return "".join(f"{byte:08b}" for byte in data)


def bits_to_bytes(bits: str) -> bytes:
    """Convert a bit-string back into bytes. Length must be a multiple of 8."""
    if len(bits) % 8 != 0:
        raise ValueError("Bit string length must be a multiple of 8.")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def bits_to_dna(bits: str) -> str:
    """Map a bit-string to a DNA sequence, 2 bits -> 1 base."""
    if len(bits) % 2 != 0:
        bits += "0"  # pad, should not normally happen (bytes give even length)
    return "".join(BIN_TO_BASE[bits[i:i + 2]] for i in range(0, len(bits), 2))


def dna_to_bits(dna: str) -> str:
    """Reverse of bits_to_dna: DNA sequence -> bit-string."""
    return "".join(BASE_TO_BIN[base] for base in dna)


def text_to_dna(text: str) -> str:
    """Convenience wrapper: UTF-8 text -> DNA sequence."""
    return bits_to_dna(bytes_to_bits(text.encode("utf-8")))


def dna_to_text(dna: str) -> str:
    """Convenience wrapper: DNA sequence -> UTF-8 text."""
    return bits_to_bytes(dna_to_bits(dna)).decode("utf-8")


# --------------------------------------------------------------------------- #
# 3. RANDOM KEY GENERATION  (Objective 5 of the synopsis)
# --------------------------------------------------------------------------- #

def generate_dna_seed_key(length: int = 8) -> str:
    """Generate a cryptographically random DNA seed key of the given length."""
    return "".join(secrets.choice(DNA_ALPHABET) for _ in range(length))


def generate_xor_key(num_bytes: int = 16) -> bytes:
    """Generate a cryptographically random XOR key stream seed."""
    return secrets.token_bytes(num_bytes)


# --------------------------------------------------------------------------- #
# 4. AUTOKEY CIPHER OVER THE 4-SYMBOL DNA ALPHABET  (Step 5)
# --------------------------------------------------------------------------- #
#
# Classic Autokey cipher: the key stream is the seed key followed by the
# plaintext itself (each symbol shifted by one seed-length). This makes the
# key stream as long as the message without ever reusing a short repeating
# key, which is the well-known weakness of the Vigenere cipher.
#
#   key_stream       = seed_key + plain_symbols[0 : len(plain) - len(seed_key)]
#   cipher_symbol[i]  = (plain_symbol[i] + key_stream[i]) mod 4
#
# Decryption recovers plain_symbol[i] sequentially, since key_stream[i] for
# i >= len(seed_key) depends only on already-decrypted plaintext symbols.


def autokey_encrypt_dna(plain_dna: str, seed_key: str) -> str:
    plain_vals = [BASE_TO_VAL[b] for b in plain_dna]
    seed_vals = [BASE_TO_VAL[b] for b in seed_key]

    key_stream = seed_vals + plain_vals[: max(0, len(plain_vals) - len(seed_vals))]
    cipher_vals = [(p + k) % 4 for p, k in zip(plain_vals, key_stream)]
    return "".join(VAL_TO_BASE[v] for v in cipher_vals)


def autokey_decrypt_dna(cipher_dna: str, seed_key: str) -> str:
    cipher_vals = [BASE_TO_VAL[b] for b in cipher_dna]
    seed_vals = [BASE_TO_VAL[b] for b in seed_key]

    plain_vals: list[int] = []
    key_stream: list[int] = list(seed_vals)

    for i, c in enumerate(cipher_vals):
        k = key_stream[i]
        p = (c - k) % 4
        plain_vals.append(p)
        if i + len(seed_vals) >= len(key_stream):
            key_stream.append(p)

    return "".join(VAL_TO_BASE[v] for v in plain_vals)


# --------------------------------------------------------------------------- #
# 5. XOR OPERATION  (Step 6)
# --------------------------------------------------------------------------- #

def xor_bits_with_key(bits: str, xor_key: bytes) -> str:
    """
    XOR a bit-string with a repeating key stream derived from xor_key bytes.
    The XOR key is expanded to a bit-string and repeated to match `bits`
    length. XOR is its own inverse, so the same function is used for both
    encryption and decryption of this stage.
    """
    key_bits = bytes_to_bits(xor_key)
    if not key_bits:
        raise ValueError("XOR key must not be empty.")
    extended = (key_bits * (len(bits) // len(key_bits) + 1))[: len(bits)]
    return "".join("1" if a != b else "0" for a, b in zip(bits, extended))


# --------------------------------------------------------------------------- #
# 6. KEY BUNDLE  (persisted so that ciphertext can later be decrypted)
# --------------------------------------------------------------------------- #

@dataclass
class KeyBundle:
    seed_key: str        # DNA seed key used by the Autokey cipher
    xor_key: bytes        # random byte key used by the XOR stage

    def to_json(self) -> str:
        return json.dumps({
            "seed_key": self.seed_key,
            "xor_key": base64.b64encode(self.xor_key).decode("ascii"),
        }, indent=2)

    @staticmethod
    def from_json(data: str) -> "KeyBundle":
        obj = json.loads(data)
        return KeyBundle(
            seed_key=obj["seed_key"],
            xor_key=base64.b64decode(obj["xor_key"]),
        )

    @staticmethod
    def generate(seed_len: int = 8, xor_len: int = 16) -> "KeyBundle":
        return KeyBundle(generate_dna_seed_key(seed_len), generate_xor_key(xor_len))


# --------------------------------------------------------------------------- #
# 7. HIGH LEVEL ENCRYPT / DECRYPT  (bytes level -- works for text AND files)
# --------------------------------------------------------------------------- #

@dataclass
class EncryptionResult:
    ciphertext: bytes          # final encrypted bytes
    key: KeyBundle              # keys required to decrypt
    plain_dna: str = field(repr=False, default="")   # intermediate stages, kept
    cipher_dna_autokey: str = field(repr=False, default="")  # for report/demo purposes


def encrypt_bytes(data: bytes, key: KeyBundle | None = None) -> EncryptionResult:
    if key is None:
        key = KeyBundle.generate()

    bits = bytes_to_bits(data)
    plain_dna = bits_to_dna(bits)
    cipher_dna = autokey_encrypt_dna(plain_dna, key.seed_key)
    cipher_bits = dna_to_bits(cipher_dna)

    # pad cipher_bits to a multiple of 8 before the XOR/byte stage
    pad = (-len(cipher_bits)) % 8
    cipher_bits_padded = cipher_bits + "0" * pad

    xored_bits = xor_bits_with_key(cipher_bits_padded, key.xor_key)
    ciphertext = bits_to_bytes(xored_bits)

    # store the pad length in the first byte so decryption can strip it
    ciphertext = bytes([pad]) + ciphertext

    return EncryptionResult(ciphertext, key, plain_dna, cipher_dna)


def decrypt_bytes(ciphertext: bytes, key: KeyBundle) -> bytes:
    pad = ciphertext[0]
    body = ciphertext[1:]

    xored_bits = bytes_to_bits(body)
    cipher_bits_padded = xor_bits_with_key(xored_bits, key.xor_key)
    cipher_bits = cipher_bits_padded[: len(cipher_bits_padded) - pad] if pad else cipher_bits_padded

    cipher_dna = bits_to_dna(cipher_bits)
    plain_dna = autokey_decrypt_dna(cipher_dna, key.seed_key)
    bits = dna_to_bits(plain_dna)
    return bits_to_bytes(bits)


# --------------------------------------------------------------------------- #
# 8. TEXT-LEVEL CONVENIENCE WRAPPERS
# --------------------------------------------------------------------------- #

def encrypt_text(plaintext: str, key: KeyBundle | None = None) -> Tuple[str, KeyBundle, EncryptionResult]:
    result = encrypt_bytes(plaintext.encode("utf-8"), key)
    b64_cipher = base64.b64encode(result.ciphertext).decode("ascii")
    return b64_cipher, result.key, result


def decrypt_text(b64_ciphertext: str, key: KeyBundle) -> str:
    ciphertext = base64.b64decode(b64_ciphertext)
    return decrypt_bytes(ciphertext, key).decode("utf-8")


# --------------------------------------------------------------------------- #
# 9. FILE-LEVEL ENCRYPT / DECRYPT
# --------------------------------------------------------------------------- #

def encrypt_file(input_path: str, output_path: str | None = None,
                  key_path: str | None = None, key: KeyBundle | None = None) -> str:
    output_path = output_path or (input_path + ".dnaenc")
    key_path = key_path or (output_path + ".key.json")

    with open(input_path, "rb") as f:
        data = f.read()

    result = encrypt_bytes(data, key)

    with open(output_path, "wb") as f:
        f.write(result.ciphertext)

    with open(key_path, "w") as f:
        f.write(result.key.to_json())

    return output_path


def decrypt_file(input_path: str, output_path: str, key_path: str) -> str:
    with open(input_path, "rb") as f:
        ciphertext = f.read()
    with open(key_path, "r") as f:
        key = KeyBundle.from_json(f.read())

    plain = decrypt_bytes(ciphertext, key)

    with open(output_path, "wb") as f:
        f.write(plain)

    return output_path
