# Password Vault

A local encrypted password manager built with C# and .NET 9.

## Features
- AES256 encryption for all stored passwords
- PBKDF2 key derivation (200,000 iterations with SHA256) from your master password
- Random IV per save for added security
- Add, retrieve, list, and delete entries via CLI

## How it works
1. You enter a master password on startup
2. The master password is stretched using PBKDF2 into a 256 bit AES key
3. All entries are serialised to JSON, encrypted with AES256 CBC, and written to vault.enc
4. A fresh random IV is generated on every save

## Run locally
```bash
dotnet run --project PasswordVault.csproj
```

## Skills demonstrated
- Symmetric encryption (AES256 CBC)
- Secure key derivation (PBKDF2 + SHA256)
- File I/O and binary data handling
- JSON serialisation
- CLI application design in C#
