# macseal

Encrypts files to a Secure Enclave key on this Mac. Decrypting needs Touch ID or your Mac password. Plaintext only ever goes through stdin and stdout.

## Install

```
swiftc -O macseal.swift -o ~/.local/bin/macseal && macseal init
```

`~/.local/bin` must exist and be on your `PATH`. `init` shows a recovery code (`MACSEAL-XXXX-…`) in a dialog. Save it in Apple Passwords. Nothing is written until you type back its last group.

## Use

```
macseal init                                   set up (once per Mac)
macseal seal < secrets.json > secrets.macseal  encrypt
macseal open "why" < secrets.macseal           decrypt (Touch ID), print the contents
macseal recover < secrets.macseal              decrypt with the recovery code instead
```

Pipe `open` straight into a program so the plaintext never touches disk:

```
macseal open "deploy" < secrets.macseal | python3 deploy.py
```

The Touch ID prompt names the file being decrypted. Only approve prompts you expected.

## Design

- The Secure Enclave key (P-256, `.userPresence`) never leaves the chip. `~/.config/macseal/` holds only its device-bound handle and the recovery public key.
- Each file is encrypted with a random AES-256-GCM key. That key is wrapped twice, via ECDH, HKDF-SHA256 and AES-GCM: once for the Secure Enclave key and once for the recovery key.
- File layout: `MSL1 | ephemeral pubkey (65) | SE wrap (60) | recovery wrap (60) | AES-GCM body`. The header is authenticated as part of the body.

## Limits

- **Keeps contents secret, but doesn't prove who sealed a file.** Anyone can seal a file to your public key.
- **Code running as you can still:**
  - trick you into approving a prompt;
  - replace `macseal` or `recovery.pub`, which affects files sealed afterwards.
- **For stronger protection,** install the binary somewhere only root can write.
- **The recovery code opens every file.** To rotate it, move `~/.config/macseal` aside, run `init` again and re-seal your files.
