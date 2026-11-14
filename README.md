# vault

Encrypts files to a Secure Enclave key on this Mac. Decrypting needs Touch ID or your Mac password. Plaintext only ever goes through stdin and stdout.

## Install

```
swiftc -O vault.swift -o ~/.local/bin/vault
vault init
```

`init` shows a recovery code (`VAULT-XXXX-…`) once and opens Passwords so you can save it. Nothing is written until you type back its last group.

## Use

```
vault seal < secrets.json > secrets.vault
vault open "deploy.sh" < secrets.vault | some-program
vault recover < secrets.vault
```

- `seal` needs no authentication.
- `open` shows the Touch ID prompt with the given reason.
- `recover` asks for the recovery code. Use it on a new Mac, or if the key is lost.

## Design

- The Secure Enclave key (P-256, `.userPresence`) never leaves the chip. `~/.config/vault/` holds only its device-bound handle and the public keys.
- Each file is encrypted with a random AES-256-GCM key. That key is wrapped twice, via ECDH, HKDF-SHA256 and AES-GCM: once for the Secure Enclave key and once for the recovery key.
- File layout: `VLT1 | ephemeral pubkey (65) | SE wrap (60) | recovery wrap (60) | AES-GCM body`. The header is authenticated as part of the body.
