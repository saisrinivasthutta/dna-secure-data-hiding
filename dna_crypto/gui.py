"""
gui.py
------
Tkinter-based graphical user interface for the Enhanced Secure Data Hiding
System using DNA Encoding and Autokey Cipher with File Encryption Support.

Run with:  python -m dna_crypto.gui
"""

import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

from .core import (
    KeyBundle,
    encrypt_text,
    decrypt_text,
    encrypt_file,
    decrypt_file,
    bytes_to_bits,
    bits_to_dna,
)

BG = "#0f172a"
PANEL = "#1e293b"
ACCENT = "#22d3ee"
TEXT_FG = "#e2e8f0"
FONT = ("Consolas", 10)
FONT_BOLD = ("Consolas", 11, "bold")


class DNACryptoApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DNA-Autokey Secure Data Hiding System — MCA Project")
        self.geometry("880x620")
        self.configure(bg=BG)

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=TEXT_FG,
                         padding=[16, 8], font=FONT_BOLD)
        style.map("TNotebook.Tab", background=[("selected", ACCENT)],
                  foreground=[("selected", "#0f172a")])

        header = tk.Label(
            self, text="Enhanced Secure Data Hiding System\nDNA Encoding + Autokey Cipher + XOR + File Encryption",
            bg=BG, fg=ACCENT, font=("Consolas", 14, "bold"), justify="center", pady=10,
        )
        header.pack(fill="x")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=10)

        self.text_tab = TextTab(nb)
        self.file_tab = FileTab(nb)
        self.key_tab = KeyTab(nb)

        nb.add(self.text_tab, text="Text Encryption / Decryption")
        nb.add(self.file_tab, text="File Encryption / Decryption")
        nb.add(self.key_tab, text="Key Generator")


class TextTab(tk.Frame):
    def __init__(self, master):
        super().__init__(master, bg=PANEL)
        self.current_key: KeyBundle | None = None

        tk.Label(self, text="Plaintext:", bg=PANEL, fg=TEXT_FG, font=FONT_BOLD).grid(
            row=0, column=0, sticky="w", padx=10, pady=(10, 0))
        self.plain_in = scrolledtext.ScrolledText(self, height=4, width=90, font=FONT)
        self.plain_in.grid(row=1, column=0, columnspan=3, padx=10, pady=5)
        self.plain_in.insert("1.0", "Attack at Dawn! MCA Project 2026.")

        tk.Button(self, text="Encrypt \u25b6", command=self.do_encrypt,
                  bg=ACCENT, font=FONT_BOLD).grid(row=2, column=0, padx=10, pady=5, sticky="w")

        tk.Label(self, text="ASCII \u2192 Binary \u2192 DNA (plaintext):", bg=PANEL, fg=TEXT_FG, font=FONT).grid(
            row=3, column=0, sticky="w", padx=10)
        self.dna_out = scrolledtext.ScrolledText(self, height=3, width=90, font=FONT)
        self.dna_out.grid(row=4, column=0, columnspan=3, padx=10, pady=2)

        tk.Label(self, text="Seed Key (DNA) / XOR Key (hex):", bg=PANEL, fg=TEXT_FG, font=FONT).grid(
            row=5, column=0, sticky="w", padx=10)
        self.key_out = tk.Entry(self, width=110, font=FONT)
        self.key_out.grid(row=6, column=0, columnspan=3, padx=10, pady=2)

        tk.Label(self, text="Ciphertext (Base64):", bg=PANEL, fg=TEXT_FG, font=FONT).grid(
            row=7, column=0, sticky="w", padx=10)
        self.cipher_out = scrolledtext.ScrolledText(self, height=3, width=90, font=FONT)
        self.cipher_out.grid(row=8, column=0, columnspan=3, padx=10, pady=2)

        tk.Button(self, text="Decrypt \u25c0 (using keys above)", command=self.do_decrypt,
                  bg="#f97316", font=FONT_BOLD).grid(row=9, column=0, padx=10, pady=10, sticky="w")

        tk.Label(self, text="Recovered Plaintext:", bg=PANEL, fg=TEXT_FG, font=FONT_BOLD).grid(
            row=10, column=0, sticky="w", padx=10)
        self.recovered_out = scrolledtext.ScrolledText(self, height=3, width=90, font=FONT)
        self.recovered_out.grid(row=11, column=0, columnspan=3, padx=10, pady=5)

    def do_encrypt(self):
        text = self.plain_in.get("1.0", "end").strip()
        if not text:
            messagebox.showwarning("Input needed", "Please enter plaintext.")
            return
        cipher_b64, key, result = encrypt_text(text)
        self.current_key = key
        self.dna_out.delete("1.0", "end")
        self.dna_out.insert("1.0", result.plain_dna)
        self.key_out.delete(0, "end")
        self.key_out.insert(0, f"seed={key.seed_key}  xor={key.xor_key.hex()}")
        self.cipher_out.delete("1.0", "end")
        self.cipher_out.insert("1.0", cipher_b64)

    def do_decrypt(self):
        if self.current_key is None:
            messagebox.showwarning("No key", "Encrypt a message first, or paste keys.")
            return
        cipher_b64 = self.cipher_out.get("1.0", "end").strip()
        try:
            plain = decrypt_text(cipher_b64, self.current_key)
            self.recovered_out.delete("1.0", "end")
            self.recovered_out.insert("1.0", plain)
        except Exception as e:
            messagebox.showerror("Decryption failed", str(e))


class FileTab(tk.Frame):
    def __init__(self, master):
        super().__init__(master, bg=PANEL)
        self.in_path = tk.StringVar()
        self.out_path = tk.StringVar()
        self.key_path = tk.StringVar()

        self._row("Input file:", self.in_path, self.browse_in, row=0)
        self._row("Output (encrypted) file:", self.out_path, self.browse_out, row=1)
        self._row("Key file:", self.key_path, self.browse_key, row=2)

        # Pre-fill with sample paths for demonstration purposes
        self.in_path.set("sample_data/sample.txt")
        self.out_path.set("sample_data/sample.txt.dnaenc")
        self.key_path.set("sample_data/sample.txt.dnaenc.key.json")

        tk.Button(self, text="Encrypt File", bg=ACCENT, font=FONT_BOLD,
                  command=self.do_encrypt_file).grid(row=3, column=0, padx=10, pady=15, sticky="w")
        tk.Button(self, text="Decrypt File", bg="#f97316", font=FONT_BOLD,
                  command=self.do_decrypt_file).grid(row=3, column=1, padx=10, pady=15, sticky="w")

        self.log = scrolledtext.ScrolledText(self, height=14, width=100, font=FONT, bg="#0b1220", fg="#a5f3fc")
        self.log.grid(row=4, column=0, columnspan=3, padx=10, pady=10)

    def _row(self, label, var, cmd, row):
        tk.Label(self, text=label, bg=PANEL, fg=TEXT_FG, font=FONT_BOLD).grid(
            row=row, column=0, sticky="w", padx=10, pady=5)
        tk.Entry(self, textvariable=var, width=70, font=FONT).grid(row=row, column=1, padx=5)
        tk.Button(self, text="Browse", command=cmd).grid(row=row, column=2, padx=5)

    def browse_in(self):
        p = filedialog.askopenfilename()
        if p:
            self.in_path.set(p)

    def browse_out(self):
        p = filedialog.asksaveasfilename()
        if p:
            self.out_path.set(p)

    def browse_key(self):
        p = filedialog.askopenfilename()
        if p:
            self.key_path.set(p)

    def do_encrypt_file(self):
        try:
            out = encrypt_file(self.in_path.get(), self.out_path.get() or None)
            self.key_path.set(out + ".key.json")
            self.log.insert("end", f"[ENCRYPT] {self.in_path.get()} -> {out}\n")
            self.log.insert("end", f"[KEY]     {out}.key.json written.\n")
        except Exception as e:
            messagebox.showerror("Encryption failed", str(e))

    def do_decrypt_file(self):
        try:
            out = decrypt_file(self.in_path.get(), self.out_path.get(), self.key_path.get())
            self.log.insert("end", f"[DECRYPT] {self.in_path.get()} -> {out}\n")
        except Exception as e:
            messagebox.showerror("Decryption failed", str(e))


class KeyTab(tk.Frame):
    def __init__(self, master):
        super().__init__(master, bg=PANEL)
        tk.Label(self, text="Random Key Generator", bg=PANEL, fg=ACCENT, font=FONT_BOLD).pack(pady=10)
        self.output = scrolledtext.ScrolledText(self, height=6, width=80, font=FONT)
        self.output.pack(pady=10)
        tk.Button(self, text="Generate New Key Bundle", bg=ACCENT, font=FONT_BOLD,
                  command=self.generate).pack()

    def generate(self):
        key = KeyBundle.generate()
        self.output.delete("1.0", "end")
        self.output.insert("1.0", key.to_json())


def main(auto_demo: bool = False, auto_tab: int = 0):
    app = DNACryptoApp()
    if auto_demo:
        def run_demo():
            app.text_tab.do_encrypt()
            app.text_tab.do_decrypt()
        app.after(500, run_demo)
    if auto_tab:
        def select_tab():
            for child in app.winfo_children():
                if isinstance(child, ttk.Notebook):
                    child.select(auto_tab)
        app.after(700, select_tab)
        if auto_tab == 1:
            def run_file_demo():
                app.file_tab.out_path.set("sample_data/sample.txt.dnaenc")
                app.file_tab.do_encrypt_file()

                def do_dec():
                    app.file_tab.in_path.set("sample_data/sample.txt.dnaenc")
                    app.file_tab.out_path.set("sample_data/sample_decrypted.txt")
                    app.file_tab.do_decrypt_file()
                app.after(400, do_dec)
            app.after(900, run_file_demo)
    app.mainloop()


if __name__ == "__main__":
    import sys
    demo = "--demo" in sys.argv
    tab = 0
    if "--tab" in sys.argv:
        tab = int(sys.argv[sys.argv.index("--tab") + 1])
    main(auto_demo=demo, auto_tab=tab)
