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

- `@nickbur/hushgard-crypto`: each person's keys (X25519 and Ed25519), room keys sealed to each member, message and file encryption (XChaCha20-Poly1305), the call key, the passphrase-protected key backup (Argon2id) and safety numbers.
- `@nickbur/hushgard-crypto/kt`: key transparency. Checks the directory's signature on a published key and a user's own key history.
- `@nickbur/hushgard-crypto/pki`: validates the X.509 certificate chains that identify devices in high-security chats.
- `@nickbur/hushgard-crypto/mls`: loads the MLS engine from [hushgard_mls](https://github.com/Nickbur/hushgard_mls) for high-security chats.

It runs in browsers and in Node.js 24.16 or newer, and ships as ES modules with TypeScript types.

## Example

Two people share a room and exchange a message:

```ts
import {
    initCrypto,
    generateIdentity,
    generateRoomKey,
    sealRoomKeyTo,
    unsealRoomKey,
    encryptMessage,
    decryptMessage,
    safetyNumber,
} from '@nickbur/hushgard-crypto';

await initCrypto(); // loads libsodium once

const alice = generateIdentity();
const bob = generateIdentity();

// Alice creates a room and gives Bob its key, sealed to his public key.
const roomKey = generateRoomKey();
const sealed = sealRoomKeyTo(roomKey, bob.x25519Pub);
const bobsRoomKey = unsealRoomKey(sealed, bob);

// A message is any JSON value; objects are padded to a size bucket before encryption.
const wire = encryptMessage({ text: 'The contract draft is in the shared folder' }, roomKey);
const message = decryptMessage(wire, bobsRoomKey);

// Both sides see the same 30 digits. Comparing them in person rules out a swapped key.
const mine = safetyNumber(alice.ed25519Pub, bob.ed25519Pub);
const theirs = safetyNumber(bob.ed25519Pub, alice.ed25519Pub);
```

Files go through `encryptBytes` and `decryptBytes` with the same room key, and `backupIdentity` / `restoreIdentity` move a person's keys to a new device under a passphrase.

## How a conversation is protected

- Each person has two key pairs, created on their own device: X25519 for receiving room keys and Ed25519 for signatures and safety numbers. The private keys never reach the server in the clear. The optional backup locks them with a key derived from a passphrase by Argon2id.
- A regular chat has one room key. It's sealed to every member's X25519 key with `crypto_box_seal`, and it encrypts each message and file with XChaCha20-Poly1305 under a fresh random nonce.
- That room key doesn't change, so a member who joins later can read the history, and regular chats have no forward secrecy. This is a deliberate trade-off. Chats that need forward secrecy and recovery after a compromised device use the high-security type, which runs on MLS.
- Messages are padded to size buckets (128 bytes up to 16 KB, then multiples of 16 KB), so the length of the ciphertext tells an observer less.
- A call in a regular chat uses a key derived from the room key. In a high-security chat it uses a secret exported from the current MLS epoch. Either key goes to LiveKit's end-to-end encryption.
- A central directory signs every published identity key. The apps check that signature, treat a key as unverified when its status can't be confirmed, check the user's own key history and warn when a contact's key changes.
- Two people can compare a 30-digit safety number computed from both their Ed25519 keys. If both screens show the same number, nobody swapped a key between them.
- In high-security chats every device carries an X.509 certificate chain from its organization up to the network root, and the apps validate it before trusting the device.

The library encrypts content and keys. What a server needs to deliver messages, such as who is in a room and when messages arrive, stays visible to that server.

## Check it yourself

[PROTOCOL.md](PROTOCOL.md) describes every format byte by byte, and [test-vectors/v1.json](test-vectors/v1.json) pins fixed inputs and outputs for them. `src/vectors.test.ts` checks this code against the vectors on every build, so an independent implementation that reproduces them speaks the same protocol.

## Install

The package isn't on npm yet. Until it is, build it from source next to [hushgard_mls](https://github.com/Nickbur/hushgard_mls). You need Node.js 24.16 or newer and [Rust](https://rustup.rs) for the MLS engine.

```bash
git clone https://github.com/Nickbur/hushgard_mls.git
git clone https://github.com/Nickbur/hushgard_crypto.git
cd hushgard_crypto
node scripts/prepare-local-deps.cjs
npm install
npm run build
```

`prepare-local-deps.cjs` compiles the MLS engine to WebAssembly and installs the wasm32 target and wasm-pack if they're missing. `npm run build` writes the compiled library to `dist/`. A project in the same folder can then depend on it with `"@nickbur/hushgard-crypto": "file:../hushgard_crypto"`.

## Development

`npm run build` is the gate: formatting, lint, a check on text and styles, types, tests with coverage thresholds (90% for every metric, 80% for every file), then the compile to `dist/`. `npm run fix` applies the Prettier and ESLint fixes. Tests sit next to the code in `src/`.

Bug reports go to [GitHub issues](https://github.com/Nickbur/hushgard_crypto/issues). A pull request is merged after you sign the [Contributor License Agreement](CLA.md), and [CONTRIBUTING.md](CONTRIBUTING.md) lists what a change has to meet. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## License

[GNU Affero General Public License v3.0](LICENSE). You can run, study, change and share the code. If you run a modified version for others over a network, the AGPL requires you to offer them its source.

The Hushgard apps, server software and services are separate products and aren't part of this repository. I build them: [hushgard.com](https://hushgard.com), [burakov.net](https://burakov.net).

<p align="center">
    <sub>Made by <a href="https://burakov.net">burakov</a> / <a href="https://hushgard.com">Hushgard</a> / <a href="https://github.com/Nickbur/hushgard_mls">MLS engine</a> / <a href="https://github.com/Nickbur/hushgard_crypto/issues">Issues</a></sub>
</p>
