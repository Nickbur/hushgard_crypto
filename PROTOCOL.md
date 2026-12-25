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
- A key is delivered to one recipient for one **scope**, `chat:<chatId>#<version>`, `topic:<topicId>#<version>`
  (§3.1) or, for a call epoch key (§6), `call:<callId>#<epoch>`, in an envelope:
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
- Messages and files use the newest version the reader holds; an older message names its version (§4).

### 3.2 Key statements

Without a signature on the key itself, a server could hand everyone a key it made and read what follows. Every chat
and topic key version, version 1 included, carries a statement by the member who made it:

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

This one-blob form stays readable for every message that names it. A file sent in chunks uses §5.1.

### 5.1 Streamed files

A file encrypted and read one chunk at a time with `crypto_secretstream_xchacha20poly1305`, so neither side holds it
whole.

- Key: 32 bytes, a random key of its own for every file (`newFileKey`). It travels as `key` (base64) in the
  `AttachmentRef` inside the signed, encrypted message payload, so only those who can open the message can open the
  file: a member who left can't, because the message is written under the newest key version. A file key is never
  reused for another file. Single-blob files (§5) stay under the room or topic key version.
- Scope: `chat:<chatId>`, `topic:<topicId>` or `mls:<chatId>` (no version: the key is the file's own). A thumbnail
  or poster of the file is one §5 blob under the same file key with the scope followed by `#thumb`.
- Chunks: the plaintext is cut into chunks of `chunkSize` bytes, 4,194,304 (4 MiB) as the apps write it and never more.
  Every chunk but the last is exactly that long and the last holds what is left, so an empty file is one empty chunk
  and no other file has one.
- `header` (24 bytes) comes from `crypto_secretstream_xchacha20poly1305_init_push(key)`.
- Part `c_i = push(state, chunk_i, UTF8("hushgard-file-v3|" + scope), tag)`, 17 bytes longer than its chunk, with
  `TAG_FINAL` on the last chunk and `TAG_MESSAGE` on every other one.
- `hash = hex(BLAKE2b-32(header || c_0 || c_1 || ...))`.
- Each part is its own object, `<objectKey>.p<i>`, `i` from 0.

The reference in the message (`AttachmentRef`) carries `stream: { "v": 1, "header": base64, "chunkSize" }`, `parts`
(how many), `hash` and `key`, all inside the signed, encrypted payload.

A reader refuses the file on any of these: a header that isn't 24 bytes; a `chunkSize` outside 1 to 4,194,304; fewer
than one part; a part of the wrong length (before the last, anything but `chunkSize + 17` bytes; at the last, more
than that, or less than 18, or less than 17 when it is the only part); a part that doesn't open in its place; a tag
other than `TAG_MESSAGE` before the last part or other than `TAG_FINAL` on it; more or fewer parts than `parts`; a
hash that doesn't match.

The hash needs no key, so whoever already holds every part (a download kept whole, a part store) checks it, and the
length of each part, first and decrypts nothing that fails.

Read part by part as it arrives, the hash can only be checked after the last part, and it is what ties the parts to
the message: a member who holds the same key can write another valid stream under the same header. A reader **must not
use any plaintext** (show, play, parse, index, save as a finished file) before the hash matched, and discards what it
decrypted when it doesn't.

## 6. Calls (regular chats)

A call has its own keys, one per **epoch**. The epoch starts at 1 and moves on whenever someone joins or leaves, so a
newcomer can't decrypt what was said before and whoever left can't decrypt what follows. A guest a host removed is the
case with a limit: members learn of it from a signed eviction (§6.1), and a server that withholds it from a member keeps
that member sealing keys to the removed guest.

- An epoch key is 32 random bytes, scoped `call:<callId>#<epoch>`, the epoch written like a key version (§3.1). A key of
  any other length is refused, by the maker and by the reader.
- One participant with an identity makes it and seals it to every other participant: a member in the §3 envelope for
  that scope, a guest as §6.1 describes. There is one key per epoch and it is never replaced: the server keeps the first
  complete set.
- **No going back.** A reader that has accepted an epoch of a call never accepts that epoch or a lower one again. The
  server chooses `callId`, so a client also remembers the ids of the calls that ended in a chat and refuses one that
  comes back.
- **Roster.** A member's entry is `<userId>:<publicKeyId>`, a guest's is
  `guest:<guestId>:<hex BLAKE2b-32 of the guest's X-Wing public key>`. Every id is printable ASCII (`0x21` to `0x7E`)
  without `:` or `|`, here and in the texts of §6.1 and §12.1, so entries sort the same way in every language.
  `rosterHash = hex(BLAKE2b-32(UTF8(entries)))`, the entries de-duplicated, sorted bytewise and joined with `\n`.
- **Statement.**
    1. `commitment = hex(BLAKE2b-32(key = rawEpochKey, UTF8("hushgard-call-key-v1")))`;
    2. `text = "hushgard-call-key-v1|" + scope + "|" + commitment + "|" + maker userId + "|" + maker publicKeyId + "|" +
       rosterHash`;
    3. statement = `{ "by": maker userId, "k": maker publicKeyId, "r": rosterHash, "s": signature over text }`.
- **Accepting a key.** A reader uses an epoch key only when its envelope opens for that scope, the statement verifies
  with the maker's published key (§2, §10), the maker's entry and the reader's own are both in the roster the reader
  observed for that epoch, and that roster hashes to `r`. Into the observed roster goes only a participant the reader
  checked: a member of the chat in the verified roster (§13) whose current key isn't held back, or a guest whose join
  tag and admission both verify and whose eviction the reader hasn't seen (§6.1), or the organization's AI while the call
  has it (§6.2). The maker applies the same test
  before sealing to anyone.
- **Media.** What LiveKit's external E2EE key provider gets, as a string and as a key shared by the room, is
  `frameKey = base64(BLAKE2b-32(key = rawEpochKey, UTF8("hushgard-call-frame-v1")))`; web, iOS and Android SDKs derive
  the media key from a string alike (PBKDF2). The key index is `epoch % 16`, one slot of LiveKit's keyring of 16. A
  device puts a new key into its slot as soon as it accepts it and keeps the older slots, so frames of both epochs
  decrypt while the others catch up; it may wait a moment before it sends under the new index, so they hold the key
  first and the audio doesn't gap.
- **Data messages.** Reactions, raised hands, the in-call chat and the pause of a screen share travel as reliable LiveKit
  data messages on the topic `hushgard-call`, encrypted by the media library under the call's current key like the media.
  The plaintext is the JSON `{"v":1,"from":<sender's participant identity>,"t":"reaction"|"hand"|"chat"|"hello"|"share",...}`.
  A receiver drops a packet that arrives unencrypted, one whose `from` isn't the identity the media server delivered it
  under, and, in a member's app, one from outside the call's key roster. A guest has no member list and takes what
  decrypts, and so does everyone in a high-security call, where only the MLS group derives the key. `from` keeps the
  server from passing one person's line on under another's name; it is not a signature, so a participant who works with
  the server could still do that. Chat lines are never stored: they live in the memory of the devices in the call and
  end with it.

High-security calls take their key from MLS instead (§8). The earlier scheme of regular chats, one key derived from the
room key, `base64(BLAKE2b-32(UTF8("hushgard-call-e2ee-v1") || rawRoomKey))`, stays in the library (`deriveCallKey`).
A regular-chat call that uses epoch keys **must not** fall back to it, even when no epoch key arrives: it has no media
until one does.

### 6.1 Guests by link

A guest with no account joins a call, and gets its keys and nothing else of the chat. The server knows a link by its id,
`linkId`.

What follows assumes an honest guest page. The guest's web page and its code come from the organization's server, so a
server that serves altered code can read everything the page holds, the address included.

- The member who makes a link draws a secret `s` of 32 random bytes and an Ed25519 key pair for this link alone. The
  address carries `#<s>.<link public key>`, both base64url without padding, in the **fragment**, which a browser doesn't
  send to any server.
- **E-mailed invitations.** When the organizer has the server e-mail an invitation, the sending server sees the whole
  address, fragment included. Against that server such a link is protected only by the host's admission and the key code
  below. An app that offers this says so, and lets the organizer share the link themselves.
- The **link record** keeps the link for the chat's members: `nonce || AEAD(s || signing seed, ad, nonce, roomKey)` in
  base64, with `ad = UTF8("hushgard-guest-link-v1|" + chatScope + "|" + linkId + "|" + link public key base64url)` under
  a key version of the chat (§3.1). The signing seed is the 32 bytes the link's Ed25519 pair is made from.
- A member's app opens a record only under the newest chat key version it holds, and makes the next version first when
  someone has left since that one was made. **Links die on every key rotation**, since whoever left knows what was in
  them: the server revokes them and members make new ones. An app drops every opened link record it keeps when it learns
  of a rotation. A server that withholds the rotation from a member keeps that member using the old record.
- Two keys are derived from the secret, `BLAKE2b-32(key = s, UTF8("hushgard-guest-link-v1|" + use))` with `use` =
  `access` or `mac`. The server stores the access token, the hex of the `access` key, and lets into the lobby only a
  guest who sends it. It says nothing about the `mac` key. An optional passcode is the server's own check, outside this
  protocol.
- **Join.** The guest's browser makes a one-time X-Wing key pair and a join tag,
  `base64(BLAKE2b-32(key = mac key, UTF8(linkId + "|" + guestId + "|" + display name + "|" + X-Wing public key base64)))`.
  `linkId` and `guestId` hold no `|`, so the text reads one way whatever the name is.
- **Key code.** A link is a bearer secret: to the protocol, everyone who holds it is the guest. A holder (another guest,
  someone the link was forwarded to) who has the server's help can put their own X-Wing key, with a join tag of its own,
  under the `guestId` and name of a guest who is waiting, and the host then admits that key. A link for one use narrows
  who can try. The key code catches it: the first 80 bits of
  `BLAKE2b-32(UTF8("hushgard-guest-code-v1|" + linkId + "|" + guestId + "|" + X-Wing public key base64))` as 16
  characters of Crockford base32 (§7.1). The guest's page and the host's lobby both show it, and the host compares the
  two over a channel the server doesn't carry. It is that long because a short code could be matched by making key pairs
  until one fits.
- **Admission.** The host who lets the guest in from the lobby signs, with the link's signing key,
  `"hushgard-guest-admit-v1|" + callId + "|" + linkId + "|" + guestId + "|" + key hash + "|" + name hash`, where
  `key hash = hex(BLAKE2b-32(guest X-Wing public key))` and `name hash = hex(BLAKE2b-32(UTF8(display name)))`. The name
  is the one the host saw, so an admitted guest can't be relabelled. The lobby alone is the server's word: participants
  seal epoch keys to a guest only when the join tag (compared in constant time) **and** an admission for this call
  verify. A server that holds neither `s` nor the signing key can't swap a guest's key or name, make up a guest, or
  admit one.
- **Eviction.** An admission holds for every later epoch of the call, so removing a guest takes a signature too, by the
  link's signing key over `"hushgard-guest-evict-v1|" + callId + "|" + linkId + "|" + guestId`. A member who has seen it
  never seals to that guest again in this call, and refuses a key whose roster names them. The server carries the
  eviction, and one that withholds it from some members leaves them treating the guest as admitted.
- **Key delivery.** A call epoch key reaches a guest in the §3 envelope with first byte `0x03`,
  `wrapKey = BLAKE2b-32(key=ss, UTF8("hushgard-guest-key-wrap-v1"))` and
  `ad = UTF8("hushgard-guest-key-wrap-v1|guest:" + hex(BLAKE2b-32(guest X-Wing public key)) + "|" + scope)`, together
  with a signature by the link's signing key over
  `"hushgard-guest-key-v1|" + scope + "|" + guestId + "|" + hex(BLAKE2b-32(envelope bytes))`. The guest checks it with
  the public key from the fragment before it opens anything, so neither the server nor another guest can hand them a key
  of their own. A guest is sealed `call:` scopes only, and never accepts an epoch it has accepted or a lower one.

Every member of the chat holds the link's signing key, so any of them can admit or evict. Someone who was a member while
the link lived keeps what they saw: with the server's help they could still answer a guest who opens that old link,
though no member seals a key to that guest.

### 6.2 The organization's AI

For live captions and notes, the organization's AI can join a regular call as a participant with keys of its own. It is
never part of a high-security call: those take their key from MLS (§8), and the AI is in no MLS group.

- **In the call roster** it has a member's entry, `<userId>:<publicKeyId>`, so the maker's statement covers it like
  anyone else. It needs no place in the chat's signed roster (§13), where it is listed, as a service, only when it is a
  member of the chat. Notes are made only for such a chat, captions also for one the AI is no member of,
  unless that chat turned AI off.
- **Accepting it.** An app puts it into the observed roster only while the server says this call has the AI, and only
  when its identity passes §2 and §10 with the key the central directory publishes for that `publicKeyId`.
- **Keys.** It receives each epoch key in the §3 member envelope. Its joining and its leaving each start a new epoch, so
  it can't open what was said before it came or after it went. It never makes an epoch key.
- **Visible to everyone.** A member's app shows it as a participant for as long as it seals keys to it, and a guest's
  page for as long as the call has it. It publishes no audio or video.
- **Other organizations.** A participant whose organization refuses AI run by another one keeps it out: it can't be
  switched on while they are in the call, and when they join a call that has it, it leaves before the next epoch is made,
  so no key of an epoch they speak in reaches it. The person is never turned away for this.
- **What this trusts.** The AI runs on the organization's server, which holds its private key. While it is in a call,
  that server can read the media of every epoch sealed to it, and it sends what it hears to the speech and language
  models the organization configured. That the AI leaves when it should is the server's rule; the members' apps decide
  only whether to seal to it.
- **Captions** are LiveKit data messages, reliable, on the topic `hushgard-captions`, accepted from the AI's participant
  identity only. The bytes are the JSON `{"id":...,"m":...}`, where `m` is a §4 transport with scope
  `call:<callId>#<epoch>`, message id `id` and the AI as author, under that epoch's raw key and signed with the AI's
  identity. The payload is `{"speaker":<participant identity>,"name":...,"text":...,"at":...,"language":<code or null>}`.
  The epoch is the one the words were said in, which may be older than the current one, so an app keeps the call's past
  epoch keys while captions are on.
- **Notes** arrive as a chat message the AI signs like any other (§4), under the chat's newest key, with the payload
  `{"text":...,"callNotes":{"callId":...}}`.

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
- Files use the streamed format (§5.1) with a random key per file and the scope `mls:<chatId>`. The key, header, hash,
    chunk size and part count travel inside the MLS-encrypted message payload.
- The call-media key of a high-security chat is the MLS exporter secret (RFC 9420 §8.5) of the
    current epoch: label `hushgard-call-e2ee-v1`, context = the call id, 32 bytes. Any Commit
    changes it, so a removed member cannot derive a later epoch's key.
- Engine bytes (KeyPackages, Commits, Welcomes, messages) travel as base64 (standard alphabet).

The author a server attaches to a message is not trusted. The engine reports the sender of every message and
Commit as MLS authenticated it, and an app shows a message only if that sender holds an X.509 credential (a Basic
one is refused), its chain passes the rules of §11 with the leaf's `CN` equal to the claimed author, and the
certificate's public key is the sender's signature key. One rule differs from §11: the leaf's end of validity is
not compared with today, because a message can arrive after the certificate of its epoch has run out. The
intermediate and the root must be valid now, and the leaf must not start more than 5 minutes ahead of the
receiver's clock. What revokes a sender is leaving the group: membership in the epoch of the message, which MLS
enforces for the current epoch and the three before it. A Commit is merged before its committer can be checked,
so a committer who fails is reported and removed. `verifyMlsSender` of `/pki` runs the message checks.
A failure of time alone (those validity windows) is not final: the app keeps the message and checks it again,
since the receiver's own clock may be what is wrong.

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

### 8.2 Messages to send later

An MLS message can't be encrypted ahead of the epoch it leaves in, so a scheduled one is kept by the node as a
copy sealed to its author, and one of the author's devices encrypts and posts it when its time comes, under the
item's id as the message id.

The copy is the message envelope of §4 under a fresh key, with that key wrapped to the author's own identity (§3):

- context: scope `hs-scheduled:<chatId>`, message id = the item's id, author = the author's `userId`;
- payload: `{"at":"<ISO 8601 time before which it may not be sent>","rev":<integer>,"body":<message payload>}`,
    padded as §4 says;
- key envelope: §3 sealed to the author's identity with scope `hs-scheduled:<itemId>`;
- on the wire: `base64(JSON({"k":"<key envelope>","m":"<message envelope>"}))`, at most 65536 characters.

`rev` is 1 for the first copy and one more with every change; every change seals a new copy. A device sends an
item only when all of this holds:

- the copy opens, and its signature is the author's own;
- `rev` is not lower than the node's revision of the item, nor than any revision this device has seen for it;
- this device doesn't know the item as cancelled;
- the signed time `at` has come on the server's clock (30 seconds of tolerance).

A node can therefore not write a message, move one to another item or chat, send one early, or make a device
that has seen a change or a cancellation send what came before it. What it still can do: delay a message or drop
it, hold a change or cancellation back from a device that never saw it (which then sends the earlier copy at its
signed time), and show each device a different state. It also learns the chat, the time, the revision and the
names of the uploaded files, never the content.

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

### 12.1 Incoming webhooks: the bot inbox

A webhook sends the server plain text, so the server reads it on arrival. It stores only a sealed copy, which members
of the chat open. A message from a webhook is signed by nobody and is shown as coming from a bot.

- Each key version of a chat (§3.1) has an inbox key pair every member can derive: an X-Wing pair from the seed
  `BLAKE2b-32(key = rawRoomKey, UTF8("hushgard-bot-inbox-v1|" + chatId + "#" + version))`, made as an identity's is (§2).
- A member's app publishes the inbox public key to the server. Any member's app publishes it again when the server's
  copy differs from the one it derives. The server takes it from members only.
- The server seals to the inbox of the chat's newest key version only, and **never to an older one once someone has
  stopped being a member**: what arrives later is not theirs to open. While the chat awaits its next key version (§3.1),
  or until that version's inbox key is published, the server refuses webhook texts as retryable (HTTP 503 with
  `Retry-After`) and asks the members who are online to make the version at once.
- A sealed text:
    1. `(kemCt, ss) = crypto_kem_xwing_enc(inbox public key)`;
    2. `wrapKey = BLAKE2b-32(key=ss, UTF8("hushgard-bot-inbox-v1"))`;
    3. `ad = UTF8("hushgard-bot-inbox-v1|" + chatId + "#" + version + "|" + messageId + "|" +
       hex(BLAKE2b-32(inbox public key)))`;
    4. envelope = base64(`0x04` \|\| kemCt \|\| nonce \|\| AEAD(UTF8(text), ad, nonce, wrapKey)).
- What the node seals for a webhook message is the JSON text `{"v":1,"text":...,"label":...,"emoji":...}` (`label`
  and `emoji` only when the sender gave them), so the sender's display name and emoji are stored sealed too; only the
  registered bot's own name stays readable to the server.
- The sealing protects what is stored, database and backups included, from anyone without the room key. It is not
  end-to-end encryption: the server saw the text, and a server that was made to keep a copy of it could.

### 12.2 Bot accounts

A bot that reads a chat or takes commands is an account with an identity of its own, like a person (§2), and decrypts
on its own machine. It gets room keys sealed like a member (§3), comes into a chat through the signed roster as a
service (§13) and signs its messages (§4). Bots are not part of high-security chats.

### 12.3 Keyed service accounts

A bot account (§12.2) and a bridge to another messenger are services: each has an identity (§2) made under its
service id, but no central account, so key transparency (§10) doesn't cover its key and the node is what serves it.
A node that served a key of its own instead would receive every room key members seal to the service. An admin of
the organization therefore endorses the key, from their own Hushgard app.

- The signed text:

  ```
  hushgard-service-endorse-v1|<orgId>|<kind>|<serviceId>|<nameHash>|<publicKeyId>|<ed25519Pub>|<xwingPub>|<issuedAt>
  ```

  `kind` is `bot` or `bridge`, `nameHash` is hex(BLAKE2b-32(UTF8(name))) of the name members see, `issuedAt` is
  ISO-8601, and the last three key fields are the service's published identity. No field other than the name may be
  empty or hold `|`, and the name isn't empty.
- The endorsement is `{by, k, issuedAt, s}`: the admin's user id, their `publicKeyId` and their signature.
- Before sealing a room key to a service, a member's app checks all of this, and seals nothing if one check fails:
    - the service's identity is its own (`userId` is the service id) and passes the binding check of §2;
    - the endorsement's signature verifies for this organization, kind, service id, shown name and key;
    - `by` is an owner or admin of the organization now. The app takes that role from the central registry, which
      holds organization membership, and never from the node: a node that could name its own admin could endorse
      its own key;
    - the admin's key is their published one: it passes §2 and §10, and isn't held as changed (§13);
    - no revocation of this `publicKeyId` is known.
- A renamed service, a new service key, a new admin key, or an endorser who stops being an admin needs a new
  endorsement.
- An admin retires a key with a revocation `{by, k, revokedAt, s}` over
  `hushgard-service-revoke-v1|<orgId>|<serviceId>|<publicKeyId>|<revokedAt>`, checked like an endorsement (signature,
  current admin, admin's key). An app that has verified one never seals to that key again, whatever endorsement comes
  with it: the service comes back with a new key. The service is also removed from its chats, which makes a new key
  version (§3.1).
- Limits: the endorsement says an admin vouched for the key, and nothing about what the holder does with what it
  reads. A malicious admin can endorse a bad bot, as they could add a bad member. A server that withholds a
  revocation delays it for apps that haven't seen it.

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

`services` names members of that entry that are services (the organization's AI, a bot account). A service member receives the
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

[test-vectors/v2.json](test-vectors/v2.json) holds fixed inputs and outputs for §2-§7.1, §8.1, §9-§11, §12.1, §12.3 and §13.
`src/vectors.test.ts` checks this implementation against them on every build.
