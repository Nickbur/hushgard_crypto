import _sodium from 'libsodium-wrappers-sumo';

/**
 * Hushgard Crypto v1: the core primitives and wire formats (byte-level spec: PROTOCOL.md).
 * Used by the Hushgard apps and by the node's AI worker. Vetted primitives via libsodium:
 *  - Identity: X25519 (crypto_box) for key-wrapping + Ed25519 for signing/safety-numbers.
 *  - Per-room key: XChaCha20-Poly1305 AEAD (random per-message nonce).
 *  - Key wrapping: crypto_box_seal (anonymous sealed box to a member's X25519 pub).
 *  - Backup: Argon2id-derived key + secretbox over the identity private keys.
 *
 * Model properties (deliberate): a static per-room key -> new members get full
 * history; identity key is client-only with a downloadable/server-deletable
 * backup; the same key restores on N devices. No forward secrecy (by design).
 * NEVER hand-rolled primitives, only libsodium.
 */

/** What this library is. The apps show it on their encryption-keys screen, linking to the source. */
export const LIBRARY = {
    name: '@nickbur/hushgard-crypto',
    version: '1.0.0',
    repository: 'https://github.com/Nickbur/hushgard_crypto',
} as const;

let sodium: typeof _sodium;
let readyPromise: Promise<void> | null = null;

export async function initCrypto(): Promise<void> {
    if (!readyPromise) {
        readyPromise = (async () => {
            await _sodium.ready;
            sodium = _sodium;
        })();
    }
    return readyPromise;
}

function ensure(): typeof _sodium {
    if (!sodium) throw new Error('hushgard-crypto not initialized: call initCrypto() first');
    return sodium;
}

const b64 = (u: Uint8Array): string => ensure().to_base64(u, _sodium.base64_variants.ORIGINAL);
const fromB64 = (s: string): Uint8Array => ensure().from_base64(s, _sodium.base64_variants.ORIGINAL);

/**
 * Verify a detached Ed25519 signature over a UTF-8 message (key-transparency
 * bindings, D3). `signatureB64`/`publicKeyB64` are standard base64. Returns false
 * on any malformed input rather than throwing.
 */
export function verifyEd25519(signatureB64: string, message: string, publicKeyB64: string): boolean {
    const s = ensure();
    try {
        return s.crypto_sign_verify_detached(fromB64(signatureB64), s.from_string(message), fromB64(publicKeyB64));
    } catch {
        return false;
    }
}

export interface Identity {
    x25519Pub: string; // base64
    x25519Priv: string; // base64
    ed25519Pub: string; // base64
    ed25519Priv: string; // base64
    publicKeyId: string; // hex(32-byte generichash of x25519 pub), 64 chars
}

export function generateIdentity(): Identity {
    const s = ensure();
    const box = s.crypto_box_keypair();
    const sign = s.crypto_sign_keypair();
    return {
        x25519Pub: b64(box.publicKey),
        x25519Priv: b64(box.privateKey),
        ed25519Pub: b64(sign.publicKey),
        ed25519Priv: b64(sign.privateKey),
        publicKeyId: publicKeyIdFor(b64(box.publicKey)),
    };
}

/** Keyless BLAKE2b of arbitrary bytes (typings require the key arg -> pass null). */
function genhash(len: number, input: Uint8Array): Uint8Array {
    return (ensure().crypto_generichash as unknown as (l: number, i: Uint8Array, k: null) => Uint8Array)(
        len,
        input,
        null,
    );
}

/** Deterministic id for an X25519 public key (hex, 64 chars -> varchar(64)). */
export function publicKeyIdFor(x25519PubB64: string): string {
    return ensure().to_hex(genhash(32, fromB64(x25519PubB64)));
}

/** A fresh symmetric room key (base64). */
export function generateRoomKey(): string {
    return b64(ensure().crypto_aead_xchacha20poly1305_ietf_keygen());
}

/** Seal a room key to a recipient's X25519 public key (anonymous sender). */
export function sealRoomKeyTo(roomKeyB64: string, recipientX25519PubB64: string): string {
    const s = ensure();
    return b64(s.crypto_box_seal(fromB64(roomKeyB64), fromB64(recipientX25519PubB64)));
}

/** Unseal a room key with my identity keypair. */
export function unsealRoomKey(sealedB64: string, id: Pick<Identity, 'x25519Pub' | 'x25519Priv'>): string {
    const s = ensure();
    const opened = s.crypto_box_seal_open(fromB64(sealedB64), fromB64(id.x25519Pub), fromB64(id.x25519Priv));
    return b64(opened);
}

/**
 * Deterministically derive the call-media E2EE key from the chat's room key.
 * Domain-separated so it can never coincide with the message/attachment key.
 * All members share the room key -> all derive the identical call key, which is
 * what LiveKit's ExternalE2EEKeyProvider needs (it HKDF-expands + ratchets it).
 * Reuses the existing room-key trust; introduces no new key distribution.
 */
export function deriveCallKey(roomKeyB64: string): string {
    const s = ensure();
    const label = s.from_string('hushgard-call-e2ee-v1');
    const rk = fromB64(roomKeyB64);
    const input = new Uint8Array(label.length + rk.length);
    input.set(label, 0);
    input.set(rk, label.length);
    return b64(genhash(32, input));
}

/**
 * Length buckets for message padding. Coarsening the plaintext length into a few
 * sizes reduces what an observer of ciphertext length learns (a metadata-leak
 * vector). Padding lives in an ignored `_p` field INSIDE the AEAD plaintext ->
 * transparent to decrypt and backward/forward-compatible (readers ignore `_p`).
 */
const PAD_BUCKETS = [128, 256, 512, 1024, 2048, 4096, 8192, 16384];
function padTarget(len: number): number {
    for (const b of PAD_BUCKETS) if (len <= b) return b;
    return Math.ceil(len / 16384) * 16384;
}

/** Add padding to a plain-object payload so its serialized length hits a bucket. */
function padPayload(payload: unknown): unknown {
    if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) return payload;
    const base = JSON.stringify(payload).length;
    const padLen = padTarget(base) - base - 9; // ~ overhead of `,"_p":"..."`
    if (padLen <= 0) return payload;
    return { ...(payload as Record<string, unknown>), _p: 'A'.repeat(padLen) };
}

/** Encrypt a message payload (any JSON) under a room key -> transport string. */
export function encryptMessage(payload: unknown, roomKeyB64: string): string {
    const s = ensure();
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const plaintext = s.from_string(JSON.stringify(padPayload(payload)));
    const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, null, null, nonce, fromB64(roomKeyB64));
    return JSON.stringify({ v: 1, n: b64(nonce), c: b64(ct) });
}

/** Decrypt a transport string under a room key -> parsed payload. */
export function decryptMessage<T = unknown>(encStr: string, roomKeyB64: string): T {
    const s = ensure();
    const { n, c } = JSON.parse(encStr) as { n: string; c: string };
    const pt = s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, fromB64(c), null, fromB64(n), fromB64(roomKeyB64));
    return JSON.parse(s.to_string(pt)) as T;
}

/**
 * Encrypt raw bytes (a file/attachment) under the same per-room key used for
 * messages. The random nonce is prepended to the ciphertext so the blob is
 * self-contained. The server only ever stores this ciphertext (blind relay).
 */
export function encryptBytes(bytes: Uint8Array, roomKeyB64: string): Uint8Array {
    const s = ensure();
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, null, null, nonce, fromB64(roomKeyB64));
    const out = new Uint8Array(nonce.length + ct.length);
    out.set(nonce, 0);
    out.set(ct, nonce.length);
    return out;
}

/** Decrypt a nonce-prefixed blob produced by {@link encryptBytes} under a room key. */
export function decryptBytes(blob: Uint8Array, roomKeyB64: string): Uint8Array {
    const s = ensure();
    const npub = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    const nonce = blob.subarray(0, npub);
    const ct = blob.subarray(npub);
    return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, null, nonce, fromB64(roomKeyB64));
}

/** Encrypt the identity's private keys under a passphrase (Argon2id) -> backup blob. */
export function backupIdentity(passphrase: string, id: Identity): string {
    const s = ensure();
    const salt = s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
    const key = s.crypto_pwhash(
        s.crypto_secretbox_KEYBYTES,
        passphrase,
        salt,
        s.crypto_pwhash_OPSLIMIT_MODERATE,
        s.crypto_pwhash_MEMLIMIT_MODERATE,
        s.crypto_pwhash_ALG_ARGON2ID13,
    );
    const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
    const secretPayload = s.from_string(
        JSON.stringify({
            x25519Priv: id.x25519Priv,
            ed25519Priv: id.ed25519Priv,
            x25519Pub: id.x25519Pub,
            ed25519Pub: id.ed25519Pub,
        }),
    );
    const ct = s.crypto_secretbox_easy(secretPayload, nonce, key);
    return JSON.stringify({ v: 1, alg: 'argon2id', salt: b64(salt), nonce: b64(nonce), ct: b64(ct) });
}

/** Restore an identity from a passphrase-protected backup blob. */
export function restoreIdentity(passphrase: string, backupStr: string): Identity {
    const s = ensure();
    const blob = JSON.parse(backupStr) as { salt: string; nonce: string; ct: string };
    const key = s.crypto_pwhash(
        s.crypto_secretbox_KEYBYTES,
        passphrase,
        fromB64(blob.salt),
        s.crypto_pwhash_OPSLIMIT_MODERATE,
        s.crypto_pwhash_MEMLIMIT_MODERATE,
        s.crypto_pwhash_ALG_ARGON2ID13,
    );
    const pt = s.crypto_secretbox_open_easy(fromB64(blob.ct), fromB64(blob.nonce), key);
    const parsed = JSON.parse(s.to_string(pt)) as Pick<
        Identity,
        'x25519Pub' | 'x25519Priv' | 'ed25519Pub' | 'ed25519Priv'
    >;
    return { ...parsed, publicKeyId: publicKeyIdFor(parsed.x25519Pub) };
}

/**
 * Safety number: a stable 30-digit fingerprint of two identities' Ed25519 keys
 * (order-independent) for out-of-band verification (defeats server MITM).
 */
export function safetyNumber(myEd25519PubB64: string, theirEd25519PubB64: string): string {
    ensure(); // throws until initCrypto() has run
    const a = fromB64(myEd25519PubB64);
    const b = fromB64(theirEd25519PubB64);
    const [x, y] = b64(a) < b64(b) ? [a, b] : [b, a];
    const combined = new Uint8Array(x.length + y.length);
    combined.set(x, 0);
    combined.set(y, x.length);
    const digest = genhash(30, combined);
    let out = '';
    for (let i = 0; i < digest.length; i += 1) out += (digest[i]! % 10).toString();
    return out.replace(/(\d{5})(?=\d)/g, '$1 ');
}
