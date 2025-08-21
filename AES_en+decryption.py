import os
from tkinterdnd2 import DND_FILES, TkinterDnD
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# --- Crypto utilities ---

def derive_key(password, salt, iterations=100_000):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

def encrypt_file(filepath, password):
    with open(filepath, 'rb') as f:
        data = f.read()

    salt = os.urandom(16)
    iv = os.urandom(12)
    key = derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()

    filename = os.path.basename(filepath)
    output_path = os.path.join(os.path.dirname(filepath), f"encrypted_{filename}")

    with open(output_path, 'wb') as f:
        f.write(salt + iv + encryptor.tag + ciphertext)

def decrypt_file(filepath, password):
    with open(filepath, 'rb') as f:
        data = f.read()

    salt = data[:16]
    iv = data[16:28]
    tag = data[28:44]
    ciphertext = data[44:]

    key = derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    filename = os.path.basename(filepath).replace(".enc", "")
    output_path = os.path.join(os.path.dirname(filepath), f"decrypted_{filename}")

    with open(output_path, 'wb') as f:
        f.write(plaintext)

# --- GUI class ---

class AESGUI(TkinterDnD.Tk):
    def __init__(self):
        super().__init__()
        self.title("AES-256-GCM File Encryptor/Decryptor")
        self.geometry("500x250")
        self.configure(bg="#f0f0f0")

        self.file_path = tk.StringVar()
        self.password = tk.StringVar()

        tk.Label(self, text="File Path:", bg="#2e9602").pack(pady=5)
        self.file_entry = tk.Entry(self, textvariable=self.file_path, width=60)
        self.file_entry.pack(pady=5)

        tk.Button(self, text="Browse", command=self.browse_file).pack(pady=5)

        tk.Label(self, text="Password:", bg="#4d9f01").pack(pady=5)
        tk.Entry(self, textvariable=self.password, show="*", width=40).pack(pady=5)

        tk.Button(self, text="Encrypt File", command=self.encrypt).pack(pady=5)
        tk.Button(self, text="Decrypt File", command=self.decrypt).pack(pady=5)

        self.drop_target_register(DND_FILES)
        self.dnd_bind('<<Drop>>', self.on_drop)

    def browse_file(self):
        filepath = filedialog.askopenfilename()
        if filepath:
            self.file_path.set(filepath)

    def on_drop(self, event):
        path = event.data.strip().replace("{", "").replace("}", "")
        if os.path.isfile(path):
            self.file_path.set(path)

    def encrypt(self):
        path = self.file_path.get()
        pw = self.password.get()
        if not path or not pw:
            messagebox.showerror("Error", "Please provide both file and password.")
            return
        try:
            encrypt_file(path, pw)
            messagebox.showinfo("Success", "File encrypted successfully!")
        except Exception as e:
            messagebox.showerror("Encryption Error", str(e))

    def decrypt(self):
        path = self.file_path.get()
        pw = self.password.get()
        if not path or not pw:
            messagebox.showerror("Error", "Please provide both file and password.")
            return
        try:
            decrypt_file(path, pw)
            messagebox.showinfo("Success", "File decrypted successfully!")
        except Exception as e:
            messagebox.showerror("Decryption Error", str(e))

# --- Run the app ---

if __name__ == "__main__":
    app = AESGUI()
    app.mainloop()