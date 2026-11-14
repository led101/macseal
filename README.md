# macseal

Encrypts files to a Secure Enclave key on this Mac. Decrypting needs Touch ID or your Mac password. Plaintext only ever goes through stdin and stdout.

## Install

```
swiftc -O macseal.swift -o ~/.local/bin/macseal && macseal init
```

`init` shows a recovery code (`MACSEAL-XXXX-…`) in a dialog, never in the terminal. Save it in Apple Passwords. Nothing is written until you type back its last group.

## Use

```
macseal seal < secrets.json > secrets.macseal
macseal open "deploy.sh" < secrets.macseal | some-program
macseal recover < secrets.macseal
```

- `seal` needs no authentication.
- `open` shows the Touch ID prompt with the given reason.
- `recover` asks for the recovery code. Use it on a new Mac, or if the key is lost.

## Design

- The Secure Enclave key (P-256, `.userPresence`) never leaves the chip. `~/.config/macseal/` holds only its device-bound handle and the public keys.
- Each file is encrypted with a random AES-256-GCM key. That key is wrapped twice, via ECDH, HKDF-SHA256 and AES-GCM: once for the Secure Enclave key and once for the recovery key.
- File layout: `MSL1 | ephemeral pubkey (65) | SE wrap (60) | recovery wrap (60) | AES-GCM body`. The header is authenticated as part of the body.
