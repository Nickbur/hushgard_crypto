# Hushgard Crypto protocol v2

How Hushgard protects messages, files, calls and keys, byte by byte. Everything here is implemented
in this repository (`src/`) and pinned by the [test vectors](test-vectors/): an independent
implementation that reproduces every vector speaks the same protocol.

The design rule is simple: **no home-made cryptography.** Every primitive comes from libsodium 1.0.22
(via `libsodium-wrappers-sumo`), X.509 handling from `@peculiar/x509`, and group messaging for
high-security chats from OpenMLS (RFC 9420) in [hushgard_mls](https://github.com/Nickbur/hushgard_mls).

Version 2 replaces version 1 outright. What it adds over v1: key delivery that resists a future
quantum computer (§3), messages signed by their author (§4), files bound to the message that names
them (§5), a safety number that covers every key of a person (§9), and a chat roster the members sign,
so the server's member list alone never decides who receives a room key (§13).

## 1. Conventions

- base64: standard RFC 4648 alphabet **with** padding (libsodium `base64_variants.ORIGINAL`).
- hex: lowercase.
- text: UTF-8. `|` joins the parts of a signed or bound text.
- BLAKE2b-N(x): libsodium `crypto_generichash` with output length N bytes and **no key**;
  BLAKE2b-N(key=k, x) with key k.
- AEAD: XChaCha20-Poly1305-IETF (`crypto_aead_xchacha20poly1305_ietf_*`), 24-byte random nonce,
  associated data as each section states.
- Signatures: detached Ed25519 (`crypto_sign_detached`) over the UTF-8 text, base64.
- Every domain-separation label starts with `hushgard-` and ends with a version; a change of format
  bumps that version.

## 2. Identity

Each person has one identity, created on their device and never sent to the server in the clear. It
belongs to their central account id (`userId`).

| Part | Primitive |
|---|---|
| Signing key pair | Ed25519 (`crypto_sign_keypair`) |
| Key-receiving key pair | X-Wing, ML-KEM-768 + X25519 (`crypto_kem_xwing_seed_keypair` from a 32-byte random seed); public key 1,216 bytes |
| `keySig` | signature by the Ed25519 key over `hushgard-identity-v2|<userId>|<xwingPub base64>` |
| `publicKeyId` | hex(BLAKE2b-32(UTF8("hushgard-pkid-v2") \|\| raw Ed25519 public key \|\| raw X-Wing public key)) |

A published identity is the tuple (`userId`, `ed25519Pub`, `xwingPub`, `keySig`, `publicKeyId`). Before
sealing anything to it or trusting a signature by it, an app checks that `publicKeyId` matches both
keys and that `keySig` verifies: a directory that swaps one of a person's keys fails here.

The same identity is on every device of that person: restored from the backup (§7) or handed over by a
device that has it (§7.1).

## 3. Room keys and key wrapping

- A **room key** is 32 random bytes (`crypto_aead_xchacha20poly1305_ietf_keygen`), base64. Topics use
  the same kind of key.
- A key is delivered to one recipient for one **scope**, `chat:<chatId>#<version>` or
  `topic:<topicId>#<version>` (§3.1), in an envelope:
    1. `(kemCt, ss) = crypto_kem_xwing_enc(recipient xwingPub)` (kemCt 1,120 bytes, ss 32 bytes);
    2. `wrapKey = BLAKE2b-32(key=ss, UTF8("hushgard-key-wrap-v2"))`;
    3. `ad = UTF8("hushgard-key-wrap-v2|" + recipient publicKeyId + "|" + scope)`;
    4. `ct = AEAD(key, ad, nonce, wrapKey)`;
    5. envelope = base64(`0x02` \|\| kemCt \|\| nonce \|\| ct), 1,193 bytes before base64.
- The recipient decapsulates with the X-Wing secret key (the seed) and opens the AEAD with the same `ad`:
  an envelope moved to another person or another chat does not open.
- Regular chats and private topics keep every key version: a member who joins later receives all of them and can read
  the history. There is no forward secrecy inside a version. Chats that need forward secrecy and post-compromise
  security use the high-security type (§8).

### 3.1 Key versions

A chat or private topic starts at version 1 and moves to the next version whenever someone stops being a member
(removed, left, banned, departed in a `succeed`, or taken out by the server because they left the organization). A
person who is gone keeps the versions they had, so they can read what was written while they were a member, and
nothing written after.

- The version is a whole number from 1 to 999,999,999, written in decimal without leading zeros, after `#` in the
  scope.
- After a removal, the server refuses new messages under the older version until the next one exists. Any remaining
  member's app makes it before its next send: a fresh key, sealed to every remaining member whose key it trusts (§13
  "Using it"), plus the key statement below. The server stores the first complete one; a second attempt at the same
  version fails, and that app takes the stored version instead. A member the maker didn't trust gets the version later,
  from any member who does, the way a keyless member gets one today.
- A person added to the chat receives every version the adding member holds, each with its statement.
- Messages, files and calls use the newest version the reader holds; an older message names its version (§4).

### 3.2 Key statements

Without a signature on the key itself, a server could hand everyone a key it made and read what follows. Every key
version, version 1 included, carries a statement by the member who made it:

1. `commitment = hex(BLAKE2b-32(key = rawKey, UTF8("hushgard-room-key-v2")))` (reveals nothing about the key);
2. `text = "hushgard-room-key-v2|" + scope + "|" + commitment + "|" + maker userId + "|" + maker publicKeyId + "|" +
   rosterHead`, where `rosterHead` is the chat's roster head (`rosterEntryHash`, §13) when the key was made, empty
   for a topic;
3. statement = `{ "by": maker userId, "k": maker publicKeyId, "h": rosterHead, "s": signature over text }`.

A reader accepts a key version only after opening it, when the statement verifies with the maker's published key
(§2, §10) and the maker was a member: in a chat, in the verified roster at `h`, where `h` is a head the reader's own
replay of the log reached. A topic has no signed roster: its membership rests on the server, which stores a version
only from a current member, so the maker of a version the server serves counts as a member when it was made (a maker
who left since doesn't lock their posts away from later members; their newest version is read with, never written
under). A version that fails is never used to write.

## 4. Messages

A message payload is any JSON value. Before encryption a plain-object payload is **padded** so that
the length of its JSON text lands on a bucket boundary: the buckets are 128, 256, 512, 1024, 2048,
4096, 8192 and 16384 bytes, then multiples of 16384. Padding is an extra string field `_p`
(the letter `A` repeated) inside the payload; readers ignore `_p`. Arrays, strings, numbers and
`null` are not padded.

Each message has a context: its scope (the key version's scope, §3.1, or `draft:<chatId>` for a draft), its id
(minted by the author's app before sending) and its author's `userId`.

1. `ad = "hushgard-msg-v2|" + scope + "|" + messageId + "|" + authorId + "|" + author publicKeyId`;
2. `c = AEAD(UTF8(JSON(padded payload)), UTF8(ad), nonce, roomKey)`;
3. `s` = the author's signature over `ad + "|" + n + "|" + c` (n and c in base64);
4. transport string: `{"v":2,"k":"<author publicKeyId>","e":<key version>,"n":"<base64 nonce>","c":"<base64 ciphertext>","s":"<base64 signature>"}`;
   `e` is present exactly when the scope has a version, and tells the reader which key to use. Changing it can't
   move a message to another version: the scope inside `ad` names the version too.

A reader rebuilds `ad` from the context it holds (the server supplies the chat, the id and the author;
lying about any of them fails the AEAD), decrypts, then checks `s` with the author's published key named
by `k`, which must belong to the author and pass §2 and §10. Everyone in a chat holds the room key, so the
AEAD alone can't tell members apart; the signature does. A message that fails the signature check is
shown as unverified, never under the name it claims. An edit is a new encryption and signature under the
same message id.

## 5. Files (attachments, thumbnails, topic media)

A file is encrypted under the room (or topic) key: `blob = nonce (24 bytes) || AEAD(bytes,
UTF8("hushgard-file-v2|" + scope), nonce, key)`. The message that references the file carries
`hex(BLAKE2b-32(blob))` inside its signed, encrypted payload; a reader checks the downloaded blob
against it before decrypting. The server only ever stores the blob and can't swap it for another one.

## 6. Calls (regular chats)

The call-media key is derived from the room key, so every member derives the same key and no new
key distribution is needed:

```
callKey = base64( BLAKE2b-32( UTF8("hushgard-call-e2ee-v1") || rawRoomKey ) )
```

It is handed to LiveKit's external E2EE key provider (which HKDF-expands and ratchets it). Its
protection against a future quantum computer is that of the room key's envelope (§3).

## 7. Identity backup

A person may keep a passphrase-protected backup of their identity:

1. `salt` = 16 random bytes; `key` = Argon2id13(passphrase, salt, `OPSLIMIT_MODERATE`,
    `MEMLIMIT_MODERATE`), 32 bytes.
2. Plaintext = UTF-8 JSON `{"v":2,"userId","ed25519Priv","xwingSeed"}` (base64 values).
3. `crypto_secretbox_easy` (XSalsa20-Poly1305) with a 24-byte random nonce.
4. Backup string = `{"v":2,"alg":"argon2id","salt":...,"nonce":...,"ct":...}` (base64 values).

Restoring rebuilds the public keys, `keySig` (Ed25519 signatures are deterministic) and `publicKeyId`.

### 7.1 Handing the identity to a new device

A device without the identity can get it from one that has it, with no passphrase:

1. The new device, signed in to the account, makes a one-time X-Wing key pair from a random 32-byte seed.
   The seed never leaves it.
2. It posts the public key to the central relay, which answers with a link id (`[A-Za-z0-9-]{1,64}`). It
   shows a QR code holding `hushgard-link-v1|<linkId>|<keyHash>`, where `keyHash` = lowercase hex of
   `BLAKE2b-32(UTF8("hushgard-identity-link-key-v1") || raw public key)` (the key itself would make a code too dense
   to scan), and a 16-character code for an existing device without a camera.
3. The code is the first 80 bits of `BLAKE2b-32(UTF8("hushgard-identity-link-code-v1") || raw public key)`
   in Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`). A typed code is compared after upper-casing,
   dropping spaces and hyphens, and reading `O` as `0` and `I` and `L` as `1`.
4. The existing device takes the key from the relay's list of the account's open links: for a scanned QR code,
   the link with that id, whose key must hash to `keyHash`; for a typed code, the one key whose code equals the
   typed one. Either way a relay can't put its own key in that place.
5. Once the person confirms, it seals the identity to that key:
    1. `(kemCt, ss) = crypto_kem_xwing_enc(public key)`;
    2. `wrapKey = BLAKE2b-32(key=ss, UTF8("hushgard-identity-link-v1"))`;
    3. `ad = UTF8("hushgard-identity-link-v1|" + linkId + "|" + userId)`;
    4. `ct = AEAD(plaintext, ad, nonce, wrapKey)`, where `plaintext` is the JSON of §7 step 2;
    5. envelope = base64(`0x01` \|\| kemCt \|\| nonce \|\| ct).
6. The new device opens it and takes the identity only when its `userId` is the account's and its
   `publicKeyId` is that of the account's published key, checked as in §10. Anyone who knows the public key
   can seal something to it, the relay included, and this check keeps a foreign identity out.

The relay keeps a link for 10 minutes, serves it to its own account only, accepts one envelope for it and
gives that envelope out once.

## 8. High-security chats (MLS)

- MLS (RFC 9420) via OpenMLS, ciphersuite **`MLS_128_MLKEM768P256_AES128GCM_SHA256_P256`** (`0x0012`,
    draft-ietf-mls-pq-ciphersuites): a hybrid ML-KEM-768 + P-256 key exchange with AES-128-GCM,
    SHA-256 and ECDSA P-256 signatures.
- Credentials start as Basic and are replaced by an X.509 certificate chain issued by the network
    PKI (§11); every device has its own credential and is admitted as §8.1 says.
- Group state lives in the engine and is persisted by the app encrypted at rest.
- The call-media key of a high-security chat is the MLS exporter secret (RFC 9420 §8.5) of the
    current epoch: label `hushgard-call-e2ee-v1`, context = the call id, 32 bytes. Any Commit
    changes it, so a removed member cannot derive a later epoch's key.
- Engine bytes (KeyPackages, Commits, Welcomes, messages) travel as base64 (standard alphabet).

### 8.1 Admitting a device

A member's app adds a device to a high-security chat only when the identity of the device's owner endorsed
that device's MLS signature key. Signing in to an account is therefore not enough to read its high-security
chats: whoever does it, or the server itself, would need the identity too.

The identity's Ed25519 key signs:

```
hushgard-mls-device-v1|<userId>|<orgId>|<deviceId>|<hex SHA-256 of the MLS signature public key>|<issuedAt>
```

The public key is the raw uncompressed P-256 point (65 bytes), `issuedAt` an ISO-8601 time, and no field
contains `|`. The endorsement is `{ "publicKeyId", "issuedAt", "signature" }`. Only a device that holds the
identity (§7, §7.1) can make one. The central PKI stores it with the certificate it issues and lists it
with the device.

Before adding a device an app checks, against the signature key of the KeyPackage it is about to add:

- the certificate chain in that KeyPackage (§11);
- the endorsement, for the user, organization and device id the certificate names;
- that the signer is the user's current published key (§10) and that key is not held back as changed (§13).

A device that fails any of these waits and is checked again later. When a device is admitted the chat shows
that its owner has a new device.

The same checks run on every leaf already in the group, after each Commit and whenever the app opens the chat: a
leaf whose certificate doesn't name its own signature key, whose endorsement no longer verifies against its owner's
current key (that key changed, or is held back as changed), or whose owner signed out of it, is removed at once,
and the app sends nothing into the group while such a leaf is in it. A device removed this way, or one that was
away until its certificate lapsed, is added again once it passes, with a fresh Welcome that replaces the copy of the
group it kept. Certificates live 7 days; each device renews its own before then and updates its leaf in every
group with a self-update Commit.

## 9. Safety numbers

A safety number lets two people confirm, out of band, that nobody sits between them. It covers both
keys of each person, so swapping either one changes it:

1. For each person, `fp = BLAKE2b-32(UTF8("hushgard-safety-v2") || UTF8(userId) || raw Ed25519 public key || raw X-Wing public key)`.
2. Order the two `fp` values bytewise (ascending); `digest` = BLAKE2b-30(first || second).
3. Each digest byte modulo 10 gives one decimal digit, 30 digits in all.
4. Shown in six groups of five digits separated by spaces.

The number is the same whichever side computes it.

## 10. Key transparency (KT)

The central directory signs every published identity key, so a server cannot silently hand out a
substituted key.

### Binding

The exact text the directory signs with its Ed25519 KT key:

```
hushgard-kt-v2|<userId>|<seq>|<publicKeyId>|<xwingPub>|<ed25519Pub>|<keySig>|<issuedAt>
```

`seq` is the decimal sequence number of that key in the user's history and `issuedAt` its ISO-8601
timestamp (each empty when absent). The directory accepts a key only when its `keySig` verifies (§2).

### Verifying one key

The key's own binding (§2) must verify in every case. Then, failing closed:

| KT status of the node | Result |
|---|---|
| Could not be determined | unverified |
| Explicitly not configured (`configured: false`) | accepted (pinning still detects changes) |
| Configured, but no directory key, or the entry lacks `signature`, `seq` or `issuedAt` | unverified |
| Configured and complete | the directory signature decides |

### Checking a user's own history

The history must be an append-only chain: `seq` runs 1, 2, ..., N with no gap; every entry's own
binding verifies; when KT is configured every entry carries a valid directory signature; and the last
entry's `publicKeyId` equals this device's. Any violation is reported as a problem.

### Pinning

Apps remember each peer's `publicKeyId` and warn when it changes, so people re-check the safety
number. A changed key receives no room key until someone in the chat has checked it (§13).

## 11. Credential certificates (PKI)

A high-security credential carries a PEM chain `leaf <- organization intermediate <- network root` (each
certificate is signed by the next one). The leaf subject is `CN=<userId>, OU=<device id>, O=<orgId>` and the
intermediate subject `CN=Hushgard Org <orgId> Intermediate CA`. The leaf serial (hex) is used for revocation
checks.

An app pins each organization's intermediate certificate the first time it fetches it, after checking that
the root signed it and that it names that organization. A different intermediate for a pinned organization
is refused and reported: the network does not rotate intermediates.

A chain is trusted for a leaf or a KeyPackage only if all of this holds:

- it has at least two certificates;
- its second certificate is, byte for byte, the pinned intermediate of the organization;
- that intermediate is signed by the network root, its issuer is the root's subject and it names the
  organization;
- the leaf is signed by the intermediate and its issuer is the intermediate's subject;
- now is inside the validity window of all three;
- the leaf subject `CN` is the expected central user id and `O` the organization;
- the leaf's public key is the MLS signature key of the leaf or KeyPackage that carries the chain.

MLS treats the certificate as opaque bytes, so without the last rule anyone could put another person's
certificate next to a key of their own.

## 12. Bots

Webhook bots post plaintext marked as not end-to-end encrypted; they hold no keys and sign nothing.

## 13. Signed roster

Who may receive a regular chat's room key is decided by an append-only log the chat's members sign,
not by the server's member list.

### Entries

An entry is a JSON object `{chatId, seq, prev, actor, actorKeyId, at, body}`: `seq` counts from 1, `prev`
is the hash of the previous signed entry (empty for the first), `actor` the user who made the change,
`actorKeyId` the publicKeyId of the key that signed it, `at` an ISO-8601 time and `body` one of:

| `op` | Fields | Allowed for |
|---|---|---|
| `create` | `type` (`dm`, `group`, `channel`), `members` [{`userId`, `role`}], `services`? | the creator, who is its only `owner`; a `dm` has exactly two people |
| `add` | `userIds`, `services`? | an owner or admin (not in a `dm`) |
| `remove` | `userId` | an owner or admin; only the owner removes an admin; nobody removes the owner |
| `leave` | | any member; a leaving owner's chat passes to the first admin in join order, else the first member |
| `role` | `userId`, `role` (`admin`, `moderator`, `member`) | the owner; an admin only between `moderator` and `member` |
| `transfer` | `userId` | the owner, to another member; the old owner becomes an admin |
| `invite` | `inviteId`, `invitePub` | an owner or admin; `invitePub` is the Ed25519 public key of the link, whose secret key lives only in the link |
| `revoke` | `inviteId` | an owner or admin |
| `join` | `inviteId`, `inviteSig` | anyone, through an open link: `inviteSig` is the link key's signature over `hushgard-roster-join-v2|<chatId>|<inviteId>|<joiner userId>` |
| `succeed` | `departed` | the next in line once the owner left the organization: `departed` names the owner and every member ahead of the actor in line who left it too (first admin in join order, else first member); they leave the roster with this entry |

`services` names members of that entry that are services (the organization's AI). A service member receives the
chat's key like anyone else but signs no change, takes no role, receives no transfer and is skipped when the next in
line is worked out.

A chat created without a log (by an organization's admin panel, which holds no identity key) gets its `create` entry
from its owner's app the first time it is opened: the owner confirms the members the server lists before signing them,
and no other entry is accepted until then.

### Signing and chaining

The signed text is `hushgard-roster-v2|` followed by the entry's canonical JSON (object keys sorted at
every level, no whitespace). The actor signs it with their Ed25519 key. The hash of a signed entry is
`hex(BLAKE2b-32(UTF8(signed text + "|" + signature)))`; the next entry's `prev` is that hash.

### Using it

An app replays the whole log: each entry must be of this chat, in sequence, chained to the previous one,
signed by a published key of its actor (§2, §10), and allowed for the actor's role at that point. It
hands a room key only to someone the verified log says is a member, keeps the last verified hash, and
refuses a later log that doesn't extend it. Whether the people a `succeed` names have left the organization is
checked only when the entry is new to the checker (the node when it stores it, an app for entries past its kept
head): an older one was checked when it was written, and its departed owner may have come back since. A person whose published key changed since the app last saw
it receives no room key until someone in the chat checks their safety number. Removals the server makes
on its own (a person leaves the organization) only ever take access away and need no signature.

## 14. Test vectors

[test-vectors/v2.json](test-vectors/v2.json) holds fixed inputs and outputs for §2-§7.1, §8.1, §9-§11 and §13.
`src/vectors.test.ts` checks this implementation against them on every build.
