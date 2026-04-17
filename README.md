# 🛡️ Security Mind - Encrypted Password Vault

Welcome to **Security Mind**, a local desktop application built to safely and securely store your sensitive credentials!

## ✨ Key Features
- **Master Password Encryption**: The application utilizes PBKDF2 with SHA-256 to securely hash and derive an encryption key from your Master Password.
- **Fernet Symmetric Encryption**: Uses the `cryptography` library to robustly encrypt your saved passwords using AES in CBC mode (Fernet). Your plaintext passwords are never stored!
- **Local Storage**: Uses `sqlite3` to securely store your data completely locally on your desktop.
- **Password Strength Checker**: Built-in Regex tool to thoroughly test if passwords meet length, uppercase, lowercase, numbers, and symbols criteria.
- **Random Password Generator**: Need a robust password? Generate a cryptographically secure random password utilizing the `secrets` module directly from your vault.

## 🚀 Getting Started

Ensure you have the requirements installed:
```bash
pip install cryptography
```

Launch the application:
```bash
python security_mind.py
```

## 🔒 Security First
- Your **Master Password** is never stored anywhere.
- If you lose your Master Password, **your data cannot be recovered**. This is by design to ensure that nobody can brute-force their way into your vault.
- A cryptographic Salt is generated and stored locally to defend against dictionary attacks.
