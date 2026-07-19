"""
cli.py
------
Command-line interface for the Enhanced Secure Data Hiding System.

Usage examples
---------------
    python -m dna_crypto.cli enc-text  --text "Hello World"
    python -m dna_crypto.cli dec-text  --cipher "<base64>" --seed-key ATCG... --xor-key <hex>
    python -m dna_crypto.cli enc-file  --in secret.pdf --out secret.pdf.dnaenc
    python -m dna_crypto.cli dec-file  --in secret.pdf.dnaenc --out secret_recovered.pdf --key secret.pdf.dnaenc.key.json
    python -m dna_crypto.cli genkey
"""

import argparse
import sys

from .core import (
    KeyBundle,
    encrypt_text,
    decrypt_text,
    encrypt_file,
    decrypt_file,
)


def cmd_enc_text(args):
    key = None
    if args.seed_key and args.xor_key:
        key = KeyBundle(args.seed_key, bytes.fromhex(args.xor_key))
    cipher_b64, used_key, result = encrypt_text(args.text, key)
    print("Plaintext        :", args.text)
    print("DNA (plain)      :", result.plain_dna)
    print("DNA (autokey)    :", result.cipher_dna_autokey)
    print("Seed Key (DNA)   :", used_key.seed_key)
    print("XOR Key (hex)    :", used_key.xor_key.hex())
    print("Ciphertext(b64)  :", cipher_b64)


def cmd_dec_text(args):
    key = KeyBundle(args.seed_key, bytes.fromhex(args.xor_key))
    plain = decrypt_text(args.cipher, key)
    print("Decrypted text   :", plain)


def cmd_enc_file(args):
    out_path = encrypt_file(args.infile, args.out, args.key)
    print(f"Encrypted -> {out_path}")
    print(f"Key file  -> {args.key or out_path + '.key.json'}")


def cmd_dec_file(args):
    out_path = decrypt_file(args.infile, args.out, args.key)
    print(f"Decrypted -> {out_path}")


def cmd_genkey(args):
    key = KeyBundle.generate(args.seed_len, args.xor_len)
    print(key.to_json())


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dna_crypto",
        description="Enhanced Secure Data Hiding System using DNA Encoding "
                     "and Autokey Cipher with File Encryption Support",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("enc-text", help="Encrypt a text message")
    p.add_argument("--text", required=True)
    p.add_argument("--seed-key", help="Optional existing DNA seed key")
    p.add_argument("--xor-key", help="Optional existing XOR key (hex)")
    p.set_defaults(func=cmd_enc_text)

    p = sub.add_parser("dec-text", help="Decrypt a text message")
    p.add_argument("--cipher", required=True, help="Base64 ciphertext")
    p.add_argument("--seed-key", required=True)
    p.add_argument("--xor-key", required=True, help="hex encoded")
    p.set_defaults(func=cmd_dec_text)

    p = sub.add_parser("enc-file", help="Encrypt a file")
    p.add_argument("--in", dest="infile", required=True)
    p.add_argument("--out", dest="out", default=None)
    p.add_argument("--key", dest="key", default=None, help="path to write key JSON")
    p.set_defaults(func=cmd_enc_file)

    p = sub.add_parser("dec-file", help="Decrypt a file")
    p.add_argument("--in", dest="infile", required=True)
    p.add_argument("--out", dest="out", required=True)
    p.add_argument("--key", dest="key", required=True)
    p.set_defaults(func=cmd_dec_file)

    p = sub.add_parser("genkey", help="Generate a new random key bundle")
    p.add_argument("--seed-len", type=int, default=8)
    p.add_argument("--xor-len", type=int, default=16)
    p.set_defaults(func=cmd_genkey)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
