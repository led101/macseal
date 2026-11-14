# macseal

Encrypts files to a Secure Enclave key on this Mac. Decrypting needs Touch ID or your Mac password. Plaintext only ever goes through stdin and stdout.

## Install

```
swiftc -O macseal.swift -o ~/.local/bin/macseal && macseal init
```

`init` shows a recovery code (`MACSEAL-XXXX-…`) in a dialog, never in the terminal. Save it in Apple Passwords. Nothing is written until you type back its last group.

## Use

```
macseal init                                   set up (once per Mac)
macseal seal < secrets.json > secrets.macseal  encrypt: read secrets.json, save the encrypted version
macseal open "why" < secrets.macseal           decrypt (Touch ID), print the contents
macseal recover < secrets.macseal              decrypt with the recovery code instead
```

Pipe `open` straight into a program so the plaintext never touches disk:

```
macseal open "deploy" < secrets.macseal | python3 deploy.py
```

## Design

- The Secure Enclave key (P-256, `.userPresence`) never leaves the chip. `~/.config/macseal/` holds only its device-bound handle and the public keys.
- Each file is encrypted with a random AES-256-GCM key. That key is wrapped twice, via ECDH, HKDF-SHA256 and AES-GCM: once for the Secure Enclave key and once for the recovery key.
- File layout: `MSL1 | ephemeral pubkey (65) | SE wrap (60) | recovery wrap (60) | AES-GCM body`. The header is authenticated as part of the body.
