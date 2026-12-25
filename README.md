<p align="center">
    <img src="docs/icon.png" width="96" height="96" alt="Hushgard">
</p>

<h1 align="center">Hushgard Crypto</h1>

<p align="center">
    <strong>The encryption library behind Hushgard.</strong><br>
    Open, so anyone can check how its messages, files, calls and keys are locked.
</p>

<p align="center">
    <a href="https://hushgard.com"><strong>Hushgard</strong></a>
    &nbsp;/&nbsp;
    <a href="PROTOCOL.md">Protocol</a>
    &nbsp;/&nbsp;
    <a href="SECURITY.md">Report a vulnerability</a>
</p>

Hushgard is private chat and calls for organizations. Every message, file and call in it is encrypted on the sender's device and can only be opened by the people in the conversation: not by the organization's server, and not by me as the maker of Hushgard. This library does that work inside the Hushgard apps. It builds on libsodium, `@peculiar/x509` and OpenMLS, and adds no cryptography of its own.

## What's inside

- `@nickbur/hushgard-crypto`: each person's identity (an Ed25519 signing key and an X-Wing key that combines ML-KEM-768 with X25519), versioned room keys sealed to each member and signed by the member who made them, signed message and file encryption (XChaCha20-Poly1305), per-epoch call keys, guest call links, the sealed inbox for webhook bots, the passphrase-protected key backup (Argon2id), the hand-over of an identity to a new device, device endorsements, admin endorsements of bot and bridge keys and safety numbers.
- `@nickbur/hushgard-crypto/kt`: key transparency. Checks the directory's signature on a published key and a user's own key history.
- `@nickbur/hushgard-crypto/roster`: the signed chat roster. Replays the log of membership changes the members signed and says who may receive a chat's key.
- `@nickbur/hushgard-crypto/pki`: validates the X.509 certificate chains that identify devices in high-security chats, against the intermediate pinned for each organization, and checks that a high-security message comes from the author it is shown under.
- `@nickbur/hushgard-crypto/mls`: loads the MLS engine from [hushgard_mls](https://github.com/Nickbur/hushgard_mls) for high-security chats.

It runs in browsers and in Node.js 24.16 or newer, and ships as ES modules with TypeScript types.

## Example

Two people share a room and exchange a message:

```ts
import {
    initCrypto,
    generateIdentity,
    publicIdentity,
    generateRoomKey,
    keyScope,
    signRoomKey,
    verifyRoomKey,
    sealKeyTo,
    openSealedKey,
    encryptMessage,
    openMessage,
    verifyMessageAuthor,
    safetyNumber,
} from '@nickbur/hushgard-crypto';

await initCrypto(); // loads libsodium once

const alice = generateIdentity('alice-account-id');
const bob = generateIdentity('bob-account-id');

// Alice creates a room and gives Bob its first key version, sealed to his public identity for this chat and
// version only, and signed by her so that a server can't hand out a key of its own.
const scope = keyScope('chat', '7f3a9c', 1);
const roomKey = generateRoomKey();
const statement = signRoomKey(roomKey, scope, alice);
const sealed = sealKeyTo(roomKey, publicIdentity(bob), scope);
const bobsRoomKey = openSealedKey(sealed, bob, scope);
const madeByAlice = verifyRoomKey(statement, bobsRoomKey, scope, publicIdentity(alice)); // true

// A message is any JSON value, bound to its chat, id and author, and signed by the author.
const context = { scope, messageId: 'msg-1', authorId: alice.userId };
const wire = encryptMessage({ text: 'The contract draft is in the shared folder' }, roomKey, context, alice);
const opened = openMessage(wire, bobsRoomKey, context);
const fromAlice = verifyMessageAuthor(opened, context, publicIdentity(alice)); // true

// Both sides see the same 30 digits. Comparing them in person rules out a swapped key.
const mine = safetyNumber(publicIdentity(alice), publicIdentity(bob));
const theirs = safetyNumber(publicIdentity(bob), publicIdentity(alice));
```

Files go through `encryptFile` and `decryptFile`, which also check the blob against the hash its message carries. Large ones go chunk by chunk through `createFileEncryptor` and `createFileDecryptor`, whose `final()` must pass before any of the plaintext is used. With every part already downloaded, `createFileHashCheck` checks them before anything is decrypted. `backupIdentity` / `restoreIdentity` move a person's keys to a new device under a passphrase. A device that already has them can also seal them to the new one (`sealIdentityForLink` / `openLinkedIdentity`).

## How a conversation is protected

- Each person has two key pairs, created on their own device: Ed25519 for signatures and an X-Wing pair for receiving keys. The signing key signs the X-Wing key, so a directory can't swap one of them unnoticed. The private keys never reach the server in the clear. The optional backup locks them with a key derived from a passphrase by Argon2id.
- A regular chat has a room key, delivered to every member through X-Wing, a hybrid of ML-KEM-768 and X25519: recorded traffic stays closed unless both are broken, a future quantum computer included. Each delivery is bound to its recipient, its chat and the key's version, and the member who made the key signs it, so a server can't hand everyone a key of its own.
- The room key encrypts each message and file with XChaCha20-Poly1305 under a fresh random nonce, bound to the chat, the message id and the author, and the author signs every message: holding the room key doesn't let a member write as someone else.
- When someone leaves or is removed, the next message goes under a new key version that only the remaining members get, so a person who is gone can't read what is written after. Earlier versions stay, so a member who joins later receives them all and reads the history; inside one version there is no forward secrecy. Chats that need forward secrecy and recovery after a compromised device use the high-security type, which runs on MLS with a hybrid post-quantum cipher suite.
- Who gets a room key is decided by a log of membership changes the chat's owner and admins sign, not by the server's member list. A server can't add a person to a chat on its own.
- Messages are padded to size buckets (128 bytes up to 16 KB, then multiples of 16 KB), so the length of the ciphertext tells an observer less.
- A call in a regular chat has a fresh key each time someone joins or leaves, sealed to every participant and signed by the person who made it. In a high-security chat the key is a secret exported from the current MLS epoch. Either key goes to LiveKit's end-to-end encryption.
- A guest joins a call through a link that carries a secret and a public key in the part of the address the browser never sends. Members check the guest's key with the secret and sign who is let in, and the guest takes a call key only with a member's signature, so a server that never saw the link can't swap a key in either direction. A link is a secret anyone holding it can use: a host who compares the guest's key code with them also catches a swap by someone who saw it. A link stops working when the chat's key changes.
- Text from a webhook bot reaches the server in the clear. The server seals it to a key only the chat's members can derive, and stores that.
- A bot that reads a chat, or a bridge to another messenger, gets room keys only while an admin of the organization vouches for its key with their own signature, so a server can't put a key of its own in the bot's place.
- A central directory signs every published identity key. The apps check that signature, treat a key as unverified when its status can't be confirmed, check the user's own key history and hold back a chat's key from a contact whose key changed until someone checks it.
- Two people can compare a 30-digit safety number computed from both keys of each of them. If both screens show the same number, nobody swapped a key between them.
- In high-security chats every device carries an X.509 certificate chain from its organization up to the network root, and the apps validate it before trusting the device. A device joins only after its owner's identity key has endorsed it, so signing in to an account isn't enough to read its high-security chats.

The library encrypts content and keys. What a server needs to deliver messages, such as who is in a room and when messages arrive, stays visible to that server.

## Check it yourself

[PROTOCOL.md](PROTOCOL.md) describes every format byte by byte, and [test-vectors/v2.json](test-vectors/v2.json) pins fixed inputs and outputs for them. `src/vectors.test.ts` checks this code against the vectors on every build, so an independent implementation that reproduces them speaks the same protocol.

## Install

```bash
npm install @nickbur/hushgard-crypto
```

The `/mls` entry also needs the engine, at exactly this version:

```bash
npm install @nickbur/hushgard-mls@1.0.0
```

To build from source, you need Node.js 24.16 or newer and [Rust](https://rustup.rs) for the MLS engine:

```bash
git clone https://github.com/Nickbur/hushgard_mls.git
git clone https://github.com/Nickbur/hushgard_crypto.git
cd hushgard_crypto
node scripts/prepare-local-deps.cjs
npm install
npm run build
```

`prepare-local-deps.cjs` compiles the MLS engine to WebAssembly and installs the wasm32 target and wasm-pack if they're missing. `npm run build` writes the compiled library to `dist/`.

## Development

`npm run build` is the gate: formatting, lint, a check on text and styles, types, tests with coverage thresholds (90% for every metric, 80% for every file), then the compile to `dist/`. `npm run fix` applies the Prettier and ESLint fixes. Tests sit next to the code in `src/`.

Bug reports go to [GitHub issues](https://github.com/Nickbur/hushgard_crypto/issues). A pull request is merged after you sign the [Contributor License Agreement](CLA.md), and [CONTRIBUTING.md](CONTRIBUTING.md) lists what a change has to meet. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Releasing

I release by tagging a commit `vX.Y.Z`. The [release workflow](.github/workflows/release.yml) stops unless the tag matches the version in `package.json`. It builds the MLS engine from the [hushgard_mls](https://github.com/Nickbur/hushgard_mls) tag named in `peerDependencies`, so that tag comes first, then runs the whole `npm run build` and publishes to npm. The package carries [provenance](https://docs.npmjs.com/generating-provenance-statements), which links it to the commit and the workflow run that built it: `npm audit signatures` checks it in your project.

## License

[GNU Affero General Public License v3.0](LICENSE). You can run, study, change and share the code. If you run a modified version for others over a network, the AGPL requires you to offer them its source.

An [additional permission](LICENSE-ADDITIONAL-PERMISSION.md) covers programs that use the library unmodified to talk to Hushgard servers, such as bots and integrations: they can carry a license of their own. The library itself stays under the AGPL.

The Hushgard apps, server software and services are separate products and aren't part of this repository. I build them: [hushgard.com](https://hushgard.com), [burakov.net](https://burakov.net).

<p align="center">
    <sub>Made by <a href="https://burakov.net">burakov</a> / <a href="https://hushgard.com">Hushgard</a> / <a href="https://github.com/Nickbur/hushgard_mls">MLS engine</a> / <a href="https://github.com/Nickbur/hushgard_crypto/issues">Issues</a></sub>
</p>
