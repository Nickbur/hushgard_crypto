# Hushgard Crypto protocol v1

How Hushgard protects messages, files, calls and keys, byte by byte. Everything here is implemented
in this repository (`src/`) and pinned by the [test vectors](test-vectors/): an independent
implementation that reproduces every vector speaks the same protocol.

The design rule is simple: **no home-made cryptography.** Every primitive comes from libsodium (via
`libsodium-wrappers-sumo`), X.509 handling from `@peculiar/x509`, and group messaging for
high-security chats from OpenMLS (RFC 9420) in [hushgard_mls](https://github.com/Nickbur/hushgard_mls).

## 1. Conventions

- base64: standard RFC 4648 alphabet **with** padding (libsodium `base64_variants.ORIGINAL`).
- hex: lowercase.
- text: UTF-8.
- BLAKE2b-N: libsodium `crypto_generichash` with output length N bytes and **no key**.
- AEAD: XChaCha20-Poly1305-IETF (`crypto_aead_xchacha20poly1305_ietf_*`), 24-byte random nonce,
    **no associated data**.
- Every domain-separation label starts with `hushgard-` and ends with a version; a change of
    format bumps that version.

## 2. Identity

Each person has one identity, created on their device and never sent to the server in the clear:

| Part | Primitive |
|---|---|
| Key-wrapping key pair | X25519 (`crypto_box_keypair`) |
| Signing key pair | Ed25519 (`crypto_sign_keypair`) |
| `publicKeyId` | hex(BLAKE2b-32(raw X25519 public key)), 64 hex characters |

The same identity is restored on every device of that person (see §7).

## 3. Room keys and key wrapping

- A **room key** is 32 random bytes (`crypto_aead_xchacha20poly1305_ietf_keygen`), base64.
- A room key is shared with a member by **sealing** it to the member's X25519 public key:
    `crypto_box_seal(roomKey, recipientX25519Pub)` (anonymous sender), base64. The member opens it
    with `crypto_box_seal_open` and their X25519 key pair.
- Regular chats use one **static** room key per room: a member who joins later can read the
    history, and there is no forward secrecy. This is deliberate. Chats that need forward secrecy
    and post-compromise security use the high-security type (§8).

## 4. Messages

A message payload is any JSON value. Before encryption a plain-object payload is **padded** so that
the length of its JSON text lands on a bucket boundary: the buckets are 128, 256, 512, 1024, 2048,
4096, 8192 and 16384 bytes, then multiples of 16384. Padding is an extra string field `_p`
(the letter `A` repeated) inside the payload; readers ignore `_p`. Arrays, strings, numbers and
`null` are not padded.

The plaintext is the UTF-8 JSON text of the (padded) payload. The transport string is:

```json
{"v":1,"n":"<base64 24-byte nonce>","c":"<base64 AEAD ciphertext>"}
```

## 5. Files (attachments)

A file is encrypted with the room key as raw bytes: `blob = nonce (24 bytes) || AEAD ciphertext`.
The server only ever stores the blob.

## 6. Calls (regular chats)

The call-media key is derived from the room key, so every member derives the same key and no new
key distribution is needed:

```
callKey = base64( BLAKE2b-32( UTF8("hushgard-call-e2ee-v1") || rawRoomKey ) )
```

It is handed to LiveKit's external E2EE key provider (which HKDF-expands and ratchets it).

## 7. Identity backup

A person may keep a passphrase-protected backup of their identity:

1. `salt` = 16 random bytes; `key` = Argon2id13(passphrase, salt, `OPSLIMIT_MODERATE`,
    `MEMLIMIT_MODERATE`), 32 bytes.
2. Plaintext = UTF-8 JSON `{"x25519Priv","ed25519Priv","x25519Pub","ed25519Pub"}` (base64 values).
3. `crypto_secretbox_easy` (XSalsa20-Poly1305) with a 24-byte random nonce.
4. Backup string = `{"v":1,"alg":"argon2id","salt":...,"nonce":...,"ct":...}` (base64 values).

Restoring recomputes `publicKeyId` from the restored X25519 public key.

## 8. High-security chats (MLS)

- MLS (RFC 9420) via OpenMLS, ciphersuite **`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`** (FIPS P-256).
- Credentials start as Basic and are replaced by an X.509 certificate chain issued by the network
    PKI (§11); every device has its own credential.
- Group state lives in the engine and is persisted by the app encrypted at rest.
- The call-media key of a high-security chat is the MLS exporter secret (RFC 9420 §8.5) of the
    current epoch: label `hushgard-call-e2ee-v1`, context = the call id, 32 bytes. Any Commit
    changes it, so a removed member cannot derive a later epoch's key.
- Engine bytes (KeyPackages, Commits, Welcomes, messages) travel as base64 (standard alphabet).

## 9. Safety numbers

A safety number lets two people confirm, out of band, that nobody sits between them:

1. Take both Ed25519 public keys; order them by their base64 text (ascending).
2. `digest` = BLAKE2b-30(first || second) (raw key bytes).
3. Each digest byte modulo 10 gives one decimal digit, 30 digits in all.
4. Shown in six groups of five digits separated by spaces.

The number is the same whichever side computes it.

## 10. Key transparency (KT)

The central directory signs every published identity key, so a server cannot silently hand out a
substituted key.

### Binding

The exact text the directory signs with its Ed25519 KT key:

```
hushgard-kt-v1|<userId>|<seq>|<publicKeyId>|<x25519Pub>|<ed25519Pub>|<issuedAt>
```

`seq` is the decimal sequence number of that key in the user's history and `issuedAt` its ISO-8601
timestamp (each empty when absent). The signature is a detached Ed25519 signature, base64.

### Verifying one key

Verification fails closed:

| KT status of the node | Result |
|---|---|
| Could not be determined | unverified |
| Explicitly not configured (`configured: false`) | accepted (pinning still detects changes) |
| Configured, but no directory key, or the entry lacks `signature`, `seq` or `issuedAt` | unverified |
| Configured and complete | the signature decides |

### Checking a user's own history

The history must be an append-only chain: `seq` runs 1, 2, ..., N with no gap; when KT is
configured every entry carries a valid signature; and the last entry's `publicKeyId` equals this
device's. Any violation is reported as a problem.

### Pinning

Apps remember each peer's `publicKeyId` and warn when it changes, so people re-check the safety
number.

## 11. Credential certificates (PKI)

A high-security credential carries a PEM chain `leaf <- organization intermediate <- network root`
(each certificate is signed by the next one). It is trusted only if:

- the chain has at least two certificates;
- now is inside the leaf's validity window;
- the leaf is signed by the intermediate and the intermediate by the network root;
- the intermediate's issuer equals the root's subject;
- (when checked) the leaf subject `CN` equals the expected central user id.

The leaf subject `OU` is the device id, and the leaf serial (hex) is used for revocation checks.

## 12. Test vectors

[test-vectors/v1.json](test-vectors/v1.json) holds fixed inputs and outputs for §2-§7, §9 and
§10. `src/vectors.test.ts` checks this implementation against them on every build.
