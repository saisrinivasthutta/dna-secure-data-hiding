"""
test_core.py
------------
Unit and functional test suite for the Enhanced Secure Data Hiding System.
Run with:  python -m pytest tests/ -v
"""

import os
import sys
import random
import string
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dna_crypto.core import (
    bytes_to_bits, bits_to_bytes, bits_to_dna, dna_to_bits,
    text_to_dna, dna_to_text,
    generate_dna_seed_key, generate_xor_key,
    autokey_encrypt_dna, autokey_decrypt_dna,
    xor_bits_with_key,
    KeyBundle, encrypt_bytes, decrypt_bytes,
    encrypt_text, decrypt_text,
    encrypt_file, decrypt_file,
)


class TestConversionUtilities(unittest.TestCase):
    def test_bytes_bits_roundtrip(self):
        data = b"Hello, MCA 2026!"
        self.assertEqual(bits_to_bytes(bytes_to_bits(data)), data)

    def test_dna_mapping_roundtrip(self):
        bits = "0100000101110100"
        dna = bits_to_dna(bits)
        self.assertEqual(len(dna), len(bits) // 2)
        self.assertEqual(dna_to_bits(dna), bits)

    def test_dna_alphabet_only_contains_ACGT(self):
        dna = text_to_dna("The quick brown fox jumps over the lazy dog 123!@#")
        self.assertTrue(set(dna).issubset({"A", "C", "G", "T"}))

    def test_text_dna_roundtrip(self):
        text = "Confidential MCA Project Data — 2026"
        self.assertEqual(dna_to_text(text_to_dna(text)), text)


class TestKeyGeneration(unittest.TestCase):
    def test_dna_seed_key_length_and_alphabet(self):
        key = generate_dna_seed_key(12)
        self.assertEqual(len(key), 12)
        self.assertTrue(set(key).issubset({"A", "C", "G", "T"}))

    def test_xor_key_length(self):
        key = generate_xor_key(20)
        self.assertEqual(len(key), 20)

    def test_keys_are_random_across_calls(self):
        keys = {generate_dna_seed_key(10) for _ in range(20)}
        self.assertGreater(len(keys), 1, "Random key generator should not repeat trivially")


class TestAutokeyCipher(unittest.TestCase):
    def test_autokey_roundtrip_short(self):
        plain = "ACGTACGTAC"
        seed = "GATTACA"
        cipher = autokey_encrypt_dna(plain, seed)
        self.assertEqual(autokey_decrypt_dna(cipher, seed), plain)

    def test_autokey_roundtrip_long_random(self):
        random.seed(42)
        plain = "".join(random.choice("ACGT") for _ in range(500))
        seed = generate_dna_seed_key(10)
        cipher = autokey_encrypt_dna(plain, seed)
        self.assertEqual(autokey_decrypt_dna(cipher, seed), plain)

    def test_autokey_changes_the_sequence(self):
        plain = "AAAAAAAAAAAAAAAA"
        seed = "CGTA"
        cipher = autokey_encrypt_dna(plain, seed)
        self.assertNotEqual(plain, cipher, "Cipher output should differ from plaintext")

    def test_diffusion_effect_of_single_symbol_change(self):
        """Changing one plaintext symbol at position 0 affects the cipher symbol
        at position 0 directly, AND the cipher symbol at position len(seed),
        because key_stream[len(seed)] = plain_vals[0] (the Autokey property:
        the key stream is fed by the plaintext itself, one seed-length later)."""
        seed = "ACGT"  # seed length 4
        p1 = "A" * 40
        p2 = "T" + "A" * 39  # change only the first symbol
        c1 = autokey_encrypt_dna(p1, seed)
        c2 = autokey_encrypt_dna(p2, seed)
        changed_positions = [i for i, (a, b) in enumerate(zip(c1, c2)) if a != b]
        # position 0 (direct effect) and position len(seed) (key-stream effect)
        self.assertEqual(changed_positions, [0, len(seed)])


class TestXorStage(unittest.TestCase):
    def test_xor_is_involution(self):
        bits = "0110100101100101"
        key = generate_xor_key(4)
        once = xor_bits_with_key(bits, key)
        twice = xor_bits_with_key(once, key)
        self.assertEqual(bits, twice)

    def test_xor_changes_data(self):
        bits = "0" * 64
        key = generate_xor_key(8)
        out = xor_bits_with_key(bits, key)
        self.assertNotEqual(bits, out)


class TestEndToEndTextEncryption(unittest.TestCase):
    def test_roundtrip_various_inputs(self):
        samples = [
            "Attack at Dawn!",
            "The quick brown fox jumps over the lazy dog.",
            "1234567890 !@#$%^&*()_+-=",
            "",  # edge case: empty string
            "A",  # edge case: single character
            "MCA Project Report " * 20,  # longer text
        ]
        for text in samples:
            with self.subTest(text=text[:30]):
                cipher_b64, key, _ = encrypt_text(text)
                recovered = decrypt_text(cipher_b64, key)
                self.assertEqual(recovered, text)

    def test_wrong_key_does_not_decrypt_correctly(self):
        text = "Top Secret Information"
        cipher_b64, key, _ = encrypt_text(text)
        wrong_key = KeyBundle.generate()
        try:
            recovered = decrypt_text(cipher_b64, wrong_key)
            self.assertNotEqual(recovered, text)
        except Exception:
            pass  # wrong key may also legitimately raise (bad padding / unicode error)

    def test_ciphertext_differs_from_plaintext(self):
        text = "Sensitive Data"
        cipher_b64, key, _ = encrypt_text(text)
        self.assertNotIn(text, cipher_b64)


class TestFileEncryption(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = os.path.join(os.path.dirname(__file__), "_tmp")
        os.makedirs(self.tmp_dir, exist_ok=True)
        self.src = os.path.join(self.tmp_dir, "input.bin")
        with open(self.src, "wb") as f:
            f.write(os.urandom(2048))  # simulate a binary file

    def test_binary_file_roundtrip(self):
        enc = os.path.join(self.tmp_dir, "input.bin.enc")
        key_path = enc + ".key.json"
        dec = os.path.join(self.tmp_dir, "input_dec.bin")

        encrypt_file(self.src, enc, key_path)
        decrypt_file(enc, dec, key_path)

        with open(self.src, "rb") as f1, open(dec, "rb") as f2:
            self.assertEqual(f1.read(), f2.read())

    def test_text_file_roundtrip(self):
        src = os.path.join(self.tmp_dir, "notes.txt")
        with open(src, "w") as f:
            f.write("Line 1\nLine 2 with punctuation!?\nनमस्ते 123\n")
        enc = src + ".enc"
        key_path = enc + ".key.json"
        dec = os.path.join(self.tmp_dir, "notes_dec.txt")

        encrypt_file(src, enc, key_path)
        decrypt_file(enc, dec, key_path)

        with open(src, "r", encoding="utf-8") as f1, open(dec, "r", encoding="utf-8") as f2:
            self.assertEqual(f1.read(), f2.read())

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
