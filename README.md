# Enhanced Secure Data Hiding System using DNA Encoding and Autokey Cipher with File Encryption Support

MCA 4th Semester Project — Source Code Package

## Folder structure

```
dna_crypto/          Core Python package
    __init__.py
    core.py           Cryptographic engine: ASCII<->binary<->DNA, Autokey cipher, XOR stage, file encryption
    cli.py             Command-line interface (python -m dna_crypto.cli ...)
    gui.py             Tkinter graphical interface (python -m dna_crypto.gui)
tests/
    test_core.py       18 automated unit/integration tests (pytest)
benchmark.py           Performance + statistical analysis script (generates charts)
sample_data/           Example plaintext file + its encrypted/decrypted output + key file
capture.sh / capture_all.sh   Scripts used to capture real GUI screenshots via Xvfb (for the report)
```

## Requirements

- Python 3.8+
- Standard library only for the core app (no third-party dependencies)
- Optional, for development/analysis only: `pytest`, `matplotlib`

Install optional dev dependencies:
```
pip install pytest matplotlib --break-system-packages
```
(omit `--break-system-packages` on Windows/most environments; it's only needed on some Debian/Ubuntu setups)

## Running the GUI

```
python -m dna_crypto.gui
```

Opens a 3-tab desktop application: Text Encryption/Decryption, File Encryption/Decryption, Key Generator.

## Running the CLI

```
# Generate a random key bundle
python -m dna_crypto.cli genkey

# Encrypt text
python -m dna_crypto.cli enc-text --text "Attack at Dawn!"

# Decrypt text (use the seed-key and xor-key printed by enc-text)
python -m dna_crypto.cli dec-text --cipher "<base64 ciphertext>" --seed-key ATCGATCG --xor-key <hex>

# Encrypt a file
python -m dna_crypto.cli enc-file --in myfile.pdf --out myfile.pdf.dnaenc

# Decrypt a file
python -m dna_crypto.cli dec-file --in myfile.pdf.dnaenc --out myfile_recovered.pdf --key myfile.pdf.dnaenc.key.json
```

## Running the tests

```
python -m pytest tests/ -v
```
All 18 tests should pass.

## Running the benchmark / generating charts

```
pip install matplotlib --break-system-packages
python benchmark.py
```
Produces timing, DNA-distribution, and avalanche-effect charts plus JSON result files in `report_assets/` (created alongside wherever you run it — adjust the `OUT` path at the top of `benchmark.py` if desired).

## How the algorithm works (summary)

1. Input (text or file) -> bytes -> 8-bit binary per byte.
2. Binary -> DNA sequence, 2 bits per nucleotide (00=A, 01=C, 10=G, 11=T).
3. A random DNA seed key and a random XOR key are generated (using Python's `secrets` CSPRNG).
4. The DNA sequence is encrypted with an Autokey cipher (mod-4 arithmetic; key stream = seed key + plaintext itself).
5. The Autokey ciphertext is converted back to binary and XORed with a repeating key stream derived from the XOR key.
6. The result is the final ciphertext (Base64-encoded for text; raw bytes for files). A key-bundle JSON file records both keys so the operation can be reversed later.

Full mathematical treatment, proofs, and complexity analysis are in the accompanying project report (Chapter 8).

## Author

(Candidate Name Placeholder) — MCA 4th Semester
Guide: Mr. M Phani Kumar, Assistant Professor
