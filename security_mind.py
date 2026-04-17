import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3
import base64
import os
import re
import secrets
import string
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DB_FILE = 'vault.db'

class CryptoManager:
    def __init__(self):
        self.key = None

    def derive_key(self, master_password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

    def set_key(self, master_password: str, salt: bytes):
        self.key = self.derive_key(master_password, salt)

    def encrypt(self, data: str) -> str:
        if not self.key:
            raise ValueError("Encryption key not set.")
        f = Fernet(self.key)
        return f.encrypt(data.encode()).decode()

    def decrypt(self, token: str) -> str:
        if not self.key:
            raise ValueError("Encryption key not set.")
        f = Fernet(self.key)
        return f.decrypt(token.encode()).decode()


class DatabaseManager:
    def __init__(self, db_name=DB_FILE):
        self.conn = sqlite3.connect(db_name)
        self.create_tables()

    def create_tables(self):
        with self.conn:
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS config (
                    id INTEGER PRIMARY KEY,
                    salt BLOB NOT NULL,
                    validation_token TEXT NOT NULL
                )
            ''')
            self.conn.execute('''
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    website TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL
                )
            ''')

    def is_setup(self):
        cur = self.conn.cursor()
        cur.execute("SELECT COUNT(*) FROM config")
        return cur.fetchone()[0] > 0

    def setup_master_password(self, salt, validation_token):
        with self.conn:
            self.conn.execute("INSERT INTO config (salt, validation_token) VALUES (?, ?)", (salt, validation_token))

    def get_config(self):
        cur = self.conn.cursor()
        cur.execute("SELECT salt, validation_token FROM config LIMIT 1")
        return cur.fetchone()

    def add_credential(self, website, username, encrypted_password):
        with self.conn:
            self.conn.execute("INSERT INTO credentials (website, username, password) VALUES (?, ?, ?)",
                              (website, username, encrypted_password))

    def get_all_credentials(self):
        cur = self.conn.cursor()
        cur.execute("SELECT id, website, username, password FROM credentials")
        return cur.fetchall()

    def update_credential(self, cred_id, website, username, encrypted_password):
        with self.conn:
            self.conn.execute("UPDATE credentials SET website=?, username=?, password=? WHERE id=?",
                              (website, username, encrypted_password, cred_id))

    def delete_credential(self, cred_id):
        with self.conn:
            self.conn.execute("DELETE FROM credentials WHERE id=?", (cred_id,))


def check_password_strength(password):
    if len(password) < 8:
        return "Weak", "red"
    
    score = 0
    if len(password) >= 12: score += 1
    if re.search(r"[a-z]", password): score += 1
    if re.search(r"[A-Z]", password): score += 1
    if re.search(r"\d", password): score += 1
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): score += 1
    
    if score < 3:
        return "Weak", "red"
    elif score < 5:
        return "Moderate", "orange"
    else:
        return "Strong", "green"


def generate_password(length=16):
    characters = string.ascii_letters + string.digits + "!@#$%^&*()"
    while True:
        pwd = ''.join(secrets.choice(characters) for _ in range(length))
        if (any(c.islower() for c in pwd) and
            any(c.isupper() for c in pwd) and
            any(c.isdigit() for c in pwd) and
            any(c in "!@#$%^&*()" for c in pwd)):
            return pwd


class SecurityMindApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Security Mind - Password Vault")
        self.root.geometry("750x550")
        
        self.db = DatabaseManager()
        self.crypto = CryptoManager()
        
        self.main_frame = ttk.Frame(self.root, padding="30")
        self.main_frame.pack(fill=tk.BOTH, expand=True)
        
        if self.db.is_setup():
            self.show_login_screen()
        else:
            self.show_setup_screen()

    def clear_frame(self):
        for widget in self.main_frame.winfo_children():
            widget.destroy()

    def show_setup_screen(self):
        self.clear_frame()
        
        ttk.Label(self.main_frame, text="Security Mind", font=("Segoe UI", 24, "bold")).pack(pady=(20, 5))
        ttk.Label(self.main_frame, text="Welcome! Create your Master Password to encrypt your vault.", font=("Segoe UI", 12)).pack(pady=5)
        ttk.Label(self.main_frame, text="Warning: If you forget this password, your data cannot be recovered.", foreground="#d32f2f", font=("Segoe UI", 10, "italic")).pack(pady=5)
        
        self.master_pwd_var = tk.StringVar()
        pwd_entry = ttk.Entry(self.main_frame, textvariable=self.master_pwd_var, show="*", width=40, font=("Segoe UI", 14))
        pwd_entry.pack(pady=20)
        
        self.strength_lbl = ttk.Label(self.main_frame, text="", font=("Segoe UI", 11, "bold"))
        self.strength_lbl.pack()
        
        self.master_pwd_var.trace_add("write", self.update_setup_strength)
        
        ttk.Button(self.main_frame, text="Initialize Vault", command=self.do_setup, style="Accent.TButton").pack(pady=30)

    def update_setup_strength(self, *args):
        pwd = self.master_pwd_var.get()
        if not pwd:
            self.strength_lbl.config(text="")
            return
        strength, color = check_password_strength(pwd)
        self.strength_lbl.config(text=f"Strength: {strength}", foreground=color)

    def do_setup(self):
        pwd = self.master_pwd_var.get()
        if len(pwd) < 8:
            messagebox.showerror("Error", "Master password must be at least 8 characters.")
            return
        
        salt = os.urandom(16)
        self.crypto.set_key(pwd, salt)
        validation_token = self.crypto.encrypt("SECURITY_MIND_VALID")
        
        self.db.setup_master_password(salt, validation_token)
        messagebox.showinfo("Success", "Vault setup successful! Your data is now encrypted.")
        self.show_vault_screen()

    def show_login_screen(self):
        self.clear_frame()
        
        ttk.Label(self.main_frame, text="Security Mind", font=("Segoe UI", 24, "bold")).pack(pady=(50, 5))
        ttk.Label(self.main_frame, text="Enter your Master Password to decrypt your vault.", font=("Segoe UI", 12)).pack(pady=10)
        
        self.login_pwd_var = tk.StringVar()
        pwd_entry = ttk.Entry(self.main_frame, textvariable=self.login_pwd_var, show="*", width=40, font=("Segoe UI", 14))
        pwd_entry.pack(pady=20)
        pwd_entry.bind('<Return>', lambda e: self.do_login())
        pwd_entry.focus()
        
        ttk.Button(self.main_frame, text="Unlock Vault", command=self.do_login, style="Accent.TButton").pack(pady=20)
        
    def do_login(self):
        pwd = self.login_pwd_var.get()
        salt, validation_token = self.db.get_config()
        
        self.crypto.set_key(pwd, salt)
        try:
            decrypted_val = self.crypto.decrypt(validation_token)
            if decrypted_val == "SECURITY_MIND_VALID":
                self.show_vault_screen()
            else:
                messagebox.showerror("Error", "Invalid Master Password")
        except InvalidToken:
            messagebox.showerror("Error", "Invalid Master Password")
            self.crypto.key = None

    def show_vault_screen(self):
        self.clear_frame()
        
        top_frame = ttk.Frame(self.main_frame)
        top_frame.pack(fill=tk.X, pady=(0, 15))
        
        ttk.Label(top_frame, text="🛡️ My Encrypted Vault", font=("Segoe UI", 18, "bold")).pack(side=tk.LEFT)
        ttk.Button(top_frame, text="🔒 Lock Vault", command=self.show_login_screen).pack(side=tk.RIGHT)
        
        # Tools frame
        tools_frame = ttk.LabelFrame(self.main_frame, text="Security Tools", padding="10")
        tools_frame.pack(fill=tk.X, pady=10)
        
        ttk.Button(tools_frame, text="⚡ Generate Strong Password", command=self.show_generator_dialog).pack(side=tk.LEFT, padx=5)
        ttk.Button(tools_frame, text="🔍 Check Password Strength", command=self.show_strength_dialog).pack(side=tk.LEFT, padx=5)
        
        # Vault List
        list_frame = ttk.Frame(self.main_frame)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        columns = ("id", "website", "username")
        self.tree = ttk.Treeview(list_frame, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("id", text="ID")
        self.tree.heading("website", text="Website / App")
        self.tree.heading("username", text="Username / Email")
        
        self.tree.column("id", width=0, stretch=tk.NO)
        self.tree.column("website", width=250, anchor=tk.W)
        self.tree.column("username", width=250, anchor=tk.W)
        
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Buttons
        btn_frame = ttk.Frame(self.main_frame)
        btn_frame.pack(fill=tk.X, pady=10)
        
        ttk.Button(btn_frame, text="➕ Add Entry", command=self.show_add_dialog, style="Accent.TButton").pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="👁️ View Password", command=self.view_password).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="📋 Copy Password", command=self.copy_password).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="🗑️ Delete", command=self.delete_entry).pack(side=tk.RIGHT, padx=5)
        
        self.load_data()

    def load_data(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        for row in self.db.get_all_credentials():
            self.tree.insert("", tk.END, values=(row[0], row[1], row[2]))

    def show_add_dialog(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("Add Credential")
        dlg.geometry("450x380")
        dlg.transient(self.root)
        dlg.grab_set()
        
        frame = ttk.Frame(dlg, padding="20")
        frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(frame, text="Website / App Name:", font=("Segoe UI", 10)).pack(anchor=tk.W, pady=(0, 5))
        site_entry = ttk.Entry(frame, width=50, font=("Segoe UI", 11))
        site_entry.pack(fill=tk.X, pady=(0, 15))
        
        ttk.Label(frame, text="Username / Email:", font=("Segoe UI", 10)).pack(anchor=tk.W, pady=(0, 5))
        user_entry = ttk.Entry(frame, width=50, font=("Segoe UI", 11))
        user_entry.pack(fill=tk.X, pady=(0, 15))
        
        ttk.Label(frame, text="Password:", font=("Segoe UI", 10)).pack(anchor=tk.W, pady=(0, 5))
        
        pwd_frame = ttk.Frame(frame)
        pwd_frame.pack(fill=tk.X, pady=(0, 5))
        
        pwd_var = tk.StringVar()
        pwd_entry = ttk.Entry(pwd_frame, textvariable=pwd_var, font=("Segoe UI", 11), show="*")
        pwd_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        def on_gen():
            new_pwd = generate_password()
            pwd_var.set(new_pwd)
            pwd_entry.config(show="") # Reveal generated
            
        ttk.Button(pwd_frame, text="Generate", command=on_gen).pack(side=tk.RIGHT)
        
        strength_lbl = ttk.Label(frame, text="", font=("Segoe UI", 10, "bold"))
        strength_lbl.pack(anchor=tk.W, pady=(0, 15))
        
        def update_str(*args):
            p = pwd_var.get()
            if p:
                s, c = check_password_strength(p)
                strength_lbl.config(text=f"Strength: {s}", foreground=c)
            else:
                strength_lbl.config(text="")
            
        pwd_var.trace_add("write", update_str)
        
        def on_save():
            site = site_entry.get().strip()
            user = user_entry.get().strip()
            pwd = pwd_var.get()
            
            if not site or not pwd:
                messagebox.showerror("Error", "Website and Password are required.")
                return
                
            enc_pwd = self.crypto.encrypt(pwd)
            self.db.add_credential(site, user, enc_pwd)
            self.load_data()
            dlg.destroy()
            
        ttk.Button(frame, text="Save to Vault", command=on_save, style="Accent.TButton").pack(pady=10)

    def _get_selected_password(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Warning", "Please select an entry.")
            return None, None, None
            
        item = self.tree.item(selected[0])
        cred_id = item['values'][0]
        
        for row in self.db.get_all_credentials():
            if row[0] == cred_id:
                enc_pwd = row[3]
                try:
                    dec_pwd = self.crypto.decrypt(enc_pwd)
                    return row[1], row[2], dec_pwd
                except Exception as e:
                    messagebox.showerror("Error", "Could not decrypt password! Data might be corrupted.")
                    return None, None, None
        return None, None, None

    def view_password(self):
        site, user, pwd = self._get_selected_password()
        if pwd is not None:
            messagebox.showinfo(f"Credentials for {site}", f"Website: {site}\nUsername: {user}\nPassword: {pwd}")
            
    def copy_password(self):
        site, user, pwd = self._get_selected_password()
        if pwd is not None:
            self.root.clipboard_clear()
            self.root.clipboard_append(pwd)
            messagebox.showinfo("Success", f"Password for '{site}' copied to clipboard!")

    def delete_entry(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Warning", "Please select an entry to delete.")
            return
            
        if messagebox.askyesno("Confirm", "Are you sure you want to delete this entry?"):
            item = self.tree.item(selected[0])
            cred_id = item['values'][0]
            self.db.delete_credential(cred_id)
            self.load_data()

    def show_generator_dialog(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("Random Password Generator")
        dlg.geometry("400x200")
        dlg.transient(self.root)
        
        frame = ttk.Frame(dlg, padding="20")
        frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(frame, text="Generated Secure Password:", font=("Segoe UI", 11)).pack(pady=(0, 10))
        
        pwd_var = tk.StringVar()
        pwd_var.set(generate_password())
        
        ttk.Entry(frame, textvariable=pwd_var, width=40, state="readonly", font=("Consolas", 14)).pack(pady=10)
        
        def copy_to_clipboard():
            self.root.clipboard_clear()
            self.root.clipboard_append(pwd_var.get())
            messagebox.showinfo("Copied", "Password copied to clipboard!")
            dlg.destroy()
            
        def regenerate():
            pwd_var.set(generate_password())
            
        btn_frame = ttk.Frame(frame)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Regenerate", command=regenerate).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Copy & Close", command=copy_to_clipboard, style="Accent.TButton").pack(side=tk.LEFT, padx=5)

    def show_strength_dialog(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("Password Strength Checker")
        dlg.geometry("400x250")
        dlg.transient(self.root)
        
        frame = ttk.Frame(dlg, padding="20")
        frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(frame, text="Enter a password to check its strength:", font=("Segoe UI", 11)).pack(anchor=tk.W, pady=(0, 10))
        
        pwd_var = tk.StringVar()
        ttk.Entry(frame, textvariable=pwd_var, width=40, font=("Segoe UI", 12)).pack(fill=tk.X, pady=(0, 15))
        
        lbl = ttk.Label(frame, text="Strength: ", font=("Segoe UI", 14, "bold"))
        lbl.pack(pady=5)
        
        details = ttk.Label(frame, text="", font=("Segoe UI", 10))
        details.pack(pady=5)
        
        def do_check(*args):
            p = pwd_var.get()
            if not p:
                lbl.config(text="Strength:")
                details.config(text="")
                return
            s, c = check_password_strength(p)
            lbl.config(text=f"Strength: {s}", foreground=c)
            
            # Show what's missing based on regex
            missing = []
            if len(p) < 12: missing.append("length (min 12)")
            if not re.search(r"[a-z]", p): missing.append("lowercase letter")
            if not re.search(r"[A-Z]", p): missing.append("uppercase letter")
            if not re.search(r"\d", p): missing.append("digit")
            if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", p): missing.append("special symbol")
            
            if missing:
                details.config(text="Missing: " + ", ".join(missing), foreground="#d32f2f")
            else:
                details.config(text="Excellent password! Covers all criteria.", foreground="#388e3c")
                
        pwd_var.trace_add("write", do_check)

if __name__ == "__main__":
    root = tk.Tk()
    
    # Simple styling enhancements
    style = ttk.Style(root)
    if 'clam' in style.theme_names():
        style.theme_use('clam')
        
    style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
    
    app = SecurityMindApp(root)
    root.mainloop()
