import _sodium from 'libsodium-wrappers-sumo';

/**
 * Hushgard Crypto v2: the core primitives and wire formats (byte-level spec: PROTOCOL.md).
 * Used by the Hushgard apps and by the node's AI worker. Vetted primitives via libsodium only:
 *  - Identity: Ed25519 for signing + an X-Wing key pair (ML-KEM-768 + X25519) for receiving keys,
 *    the X-Wing key signed by the Ed25519 key (`keySig`) so neither can be swapped alone.
 *  - Per-room key: XChaCha20-Poly1305 AEAD, bound to its chat, message id and author.
 *  - Key wrapping: X-Wing encapsulation -> AEAD, bound to the recipient key and the chat or topic.
 *  - Messages are signed by their author's Ed25519 key.
 *  - Backup: Argon2id-derived key + secretbox over the identity secrets.
 *  - A new device gets the identity from the backup or sealed to it by an existing device, and its
 *    MLS key is endorsed by the identity before others admit it to a high-security chat.
 *
 * Model properties (deliberate): a static per-room key -> new members get full history; the identity
 * is client-only with a downloadable / server-deletable backup; the same identity restores on N
 * devices. No forward secrecy (by design; high-security chats use MLS).
 */

/** What this library is. The apps show it on their encryption-keys screen, linking to the source. */
export const LIBRARY = {
    name: '@nickbur/hushgard-crypto',
    version: '1.0.0',
    repository: 'https://github.com/Nickbur/hushgard_crypto',
} as const;

/** The protocol version every v2 wire format carries. */
export const PROTOCOL_VERSION = 2;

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
const utf8 = (s: string): Uint8Array => ensure().from_string(s);

function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
        out.set(p, at);
        at += p.length;
    }
    return out;
}

/** BLAKE2b of `input`, `len` bytes, optionally keyed (typings require the key arg -> pass null). */
function genhash(len: number, input: Uint8Array, key: Uint8Array | null = null): Uint8Array {
    return (ensure().crypto_generichash as unknown as (l: number, i: Uint8Array, k: Uint8Array | null) => Uint8Array)(
        len,
        input,
        key,
    );
}

/**
 * Verify a detached Ed25519 signature over a UTF-8 message (key-transparency bindings, message and
 * roster signatures). `signatureB64` / `publicKeyB64` are standard base64. False on malformed input.
 */
export function verifyEd25519(signatureB64: string, message: string, publicKeyB64: string): boolean {
    const s = ensure();
    try {
        return s.crypto_sign_verify_detached(fromB64(signatureB64), utf8(message), fromB64(publicKeyB64));
    } catch {
        return false;
    }
}

/** hex BLAKE2b-32 of a UTF-8 text (roster entry hashes). */
export function textHash(text: string): string {
    return ensure().to_hex(genhash(32, utf8(text)));
}

/** Detached Ed25519 signature over a UTF-8 message, base64. */
export function signEd25519(message: string, privateKeyB64: string): string {
    return b64(ensure().crypto_sign_detached(utf8(message), fromB64(privateKeyB64)));
}

// ---------------------------------------------------------------------------------------------------
// Identity

/** The public half of an identity: what the key directory publishes and peers seal keys to. */
export interface PublicIdentity {
    userId: string;
    ed25519Pub: string; // base64, 32 bytes
    xwingPub: string; // base64, 1216 bytes
    /** Ed25519 signature (by `ed25519Pub`) over `hushgard-identity-v2|<userId>|<xwingPub>`. */
    keySig: string;
    /** hex(BLAKE2b-32("hushgard-pkid-v2" || ed25519Pub || xwingPub)), 64 hex characters. */
    publicKeyId: string;
}

/** A full identity: the public half plus the secrets that never leave the person's devices. */
export interface Identity extends PublicIdentity {
    ed25519Priv: string; // base64, 64 bytes (libsodium secret key)
    xwingSeed: string; // base64, 32 bytes: the X-Wing secret key is derived from it
}

/** Deterministic id of an identity's public keys. */
export function publicKeyIdFor(ed25519PubB64: string, xwingPubB64: string): string {
    return ensure().to_hex(genhash(32, concat(utf8('hushgard-pkid-v2'), fromB64(ed25519PubB64), fromB64(xwingPubB64))));
}

function identityBindingText(userId: string, xwingPubB64: string): string {
    return `hushgard-identity-v2|${userId}|${xwingPubB64}`;
}

/** Build the identity of `userId` from its two secrets (a new identity, or a restored backup). */
function identityFromSecrets(userId: string, ed25519Priv: Uint8Array, xwingSeed: Uint8Array): Identity {
    const s = ensure();
    const ed25519Pub = b64(s.crypto_sign_ed25519_sk_to_pk(ed25519Priv));
    const xwingPub = b64(s.crypto_kem_xwing_seed_keypair(xwingSeed).publicKey);
    const ed25519PrivB64 = b64(ed25519Priv);
    return {
        userId,
        ed25519Pub,
        xwingPub,
        keySig: signEd25519(identityBindingText(userId, xwingPub), ed25519PrivB64),
        publicKeyId: publicKeyIdFor(ed25519Pub, xwingPub),
        ed25519Priv: ed25519PrivB64,
        xwingSeed: b64(xwingSeed),
    };
}

/** A fresh identity for `userId` (the central account id it is published under). */
export function generateIdentity(userId: string): Identity {
    const s = ensure();
    return identityFromSecrets(
        userId,
        s.crypto_sign_keypair().privateKey,
        s.randombytes_buf(s.crypto_kem_xwing_SEEDBYTES),
    );
}

/** The public half of an identity (what is published). */
export function publicIdentity(id: PublicIdentity): PublicIdentity {
    return {
        userId: id.userId,
        ed25519Pub: id.ed25519Pub,
        xwingPub: id.xwingPub,
        keySig: id.keySig,
        publicKeyId: id.publicKeyId,
    };
}

/**
 * Is this published identity self-consistent: `keySig` is the Ed25519 key's signature binding the
 * X-Wing key to the user, and `publicKeyId` matches both keys. A directory that swaps one key of a
 * person (and not the other) fails here before anything is sealed to it.
 */
export function verifyIdentityBinding(k: PublicIdentity): boolean {
    ensure();
    try {
        if (publicKeyIdFor(k.ed25519Pub, k.xwingPub) !== k.publicKeyId) return false;
    } catch {
        return false;
    }
    return verifyEd25519(k.keySig, identityBindingText(k.userId, k.xwingPub), k.ed25519Pub);
}

// ---------------------------------------------------------------------------------------------------
// Room keys and key wrapping

/** A fresh symmetric room (or topic) key, base64 32 bytes. */
export function generateRoomKey(): string {
    return b64(ensure().crypto_aead_xchacha20poly1305_ietf_keygen());
}

export type KeyScopeKind = 'chat' | 'topic';

/** Nine digits: far more than a chat will ever need, and short enough that every parser agrees on it. */
const MAX_KEY_VERSION = 999_999_999;

/**
 * The scope of one version of a chat's or topic's key: `chat:<id>#<version>`. A chat gets a new key version whenever
 * someone leaves it, so a person who is gone can't read what is written after. Every envelope, message and file is
 * bound to the versioned scope, so nothing moves between versions.
 */
export function keyScope(kind: KeyScopeKind, id: string, version: number): string {
    if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
        throw new Error('a key version is a whole number from 1');
    }
    if (!id || id.includes('#') || id.includes('|')) throw new Error('not a chat or topic id');
    return `${kind}:${id}#${version}`;
}

const KEY_SCOPE = /^(chat|topic):([^#|]+)#([1-9][0-9]{0,8})$/;

/** The parts of a versioned key scope, or null for any other scope (`draft:<chatId>`, an unversioned one). */
export function parseKeyScope(scope: string): { kind: KeyScopeKind; id: string; version: number } | null {
    const m = KEY_SCOPE.exec(scope);
    return m ? { kind: m[1] as KeyScopeKind, id: m[2]!, version: Number(m[3]) } : null;
}

/** Who made a key version, signed: without it a server could hand everyone a key of its own and read what follows. */
export interface RoomKeyStatement {
    /** The member who made this key version. */
    by: string;
    /** Their publicKeyId: which key signed. */
    k: string;
    /** The chat's roster head when the key was made (`rosterEntryHash`), empty where there is no signed roster. */
    h: string;
    s: string;
}

const ROOM_KEY_LABEL = 'hushgard-room-key-v2';

function roomKeyStatementText(scope: string, keyB64: string, by: string, k: string, h: string): string {
    // A keyed hash commits to the key without revealing it: the statement is stored on the server.
    const commitment = ensure().to_hex(genhash(32, utf8(ROOM_KEY_LABEL), fromB64(keyB64)));
    return `${ROOM_KEY_LABEL}|${scope}|${commitment}|${by}|${k}|${h}`;
}

/** Sign a key version as its maker. `rosterHead` lets readers check the maker was a member at that point. */
export function signRoomKey(
    keyB64: string,
    scope: string,
    maker: Pick<Identity, 'userId' | 'publicKeyId' | 'ed25519Priv'>,
    rosterHead = '',
): RoomKeyStatement {
    if (!parseKeyScope(scope)) throw new Error('a key statement needs a versioned scope');
    const text = roomKeyStatementText(scope, keyB64, maker.userId, maker.publicKeyId, rosterHead);
    return { by: maker.userId, k: maker.publicKeyId, h: rosterHead, s: signEd25519(text, maker.ed25519Priv) };
}

/** Is `keyB64` the key `maker` made for `scope`: their key named, self-consistent, and their signature over it. */
export function verifyRoomKey(
    statement: RoomKeyStatement,
    keyB64: string,
    scope: string,
    maker: PublicIdentity,
): boolean {
    if (!parseKeyScope(scope)) return false;
    return (
        maker.userId === statement.by &&
        maker.publicKeyId === statement.k &&
        verifyIdentityBinding(maker) &&
        verifyEd25519(
            statement.s,
            roomKeyStatementText(scope, keyB64, statement.by, statement.k, statement.h),
            maker.ed25519Pub,
        )
    );
}

const WRAP_VERSION = 0x02;
const WRAP_LABEL = 'hushgard-key-wrap-v2';

function wrapAd(recipientPublicKeyId: string, scope: string): Uint8Array {
    return utf8(`${WRAP_LABEL}|${recipientPublicKeyId}|${scope}`);
}

/** How an X-Wing envelope is told apart: its first byte and the label its wrap key is derived under. */
interface EnvelopeKind {
    version: number;
    label: string;
    /** What a refusal calls it. */
    name: string;
}

/** X-Wing encapsulation to `xwingPub`, the shared secret keying an AEAD over `plaintext` bound to `ad`. */
function sealToXwing(xwingPub: Uint8Array, kind: EnvelopeKind, ad: Uint8Array, plaintext: Uint8Array): string {
    const s = ensure();
    const { ciphertext, sharedSecret } = s.crypto_kem_xwing_enc(xwingPub);
    const wrapKey = genhash(32, utf8(kind.label), sharedSecret);
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, ad, null, nonce, wrapKey);
    return b64(concat(new Uint8Array([kind.version]), ciphertext, nonce, ct));
}

/** Open an envelope of `kind` with the X-Wing seed (throws on a foreign, moved or damaged one). */
function openFromXwing(envelopeB64: string, xwingSeed: string, kind: EnvelopeKind, ad: Uint8Array): Uint8Array {
    const s = ensure();
    const env = fromB64(envelopeB64);
    const kemBytes = s.crypto_kem_xwing_CIPHERTEXTBYTES;
    const npub = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    if (env[0] !== kind.version || env.length < 1 + kemBytes + npub + 16) throw new Error(`not ${kind.name}`);
    const kemCt = env.subarray(1, 1 + kemBytes);
    const nonce = env.subarray(1 + kemBytes, 1 + kemBytes + npub);
    const ct = env.subarray(1 + kemBytes + npub);
    const secretKey = s.crypto_kem_xwing_seed_keypair(fromB64(xwingSeed)).privateKey;
    const sharedSecret = s.crypto_kem_xwing_dec(kemCt, secretKey);
    const wrapKey = genhash(32, utf8(kind.label), sharedSecret);
    return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, ad, nonce, wrapKey);
}

const KEY_ENVELOPE: EnvelopeKind = { version: WRAP_VERSION, label: WRAP_LABEL, name: 'a v2 key envelope' };

/**
 * Seal a room / topic key to one recipient for one scope (`chat:<id>`, `topic:<id>`): X-Wing
 * encapsulation to the recipient, the shared secret keys an AEAD bound to the recipient's key id and
 * the scope, so an envelope can be moved neither to another person nor to another chat. Refuses a
 * recipient whose identity binding doesn't verify.
 */
export function sealKeyTo(keyB64: string, recipient: PublicIdentity, scope: string): string {
    ensure();
    if (!verifyIdentityBinding(recipient)) throw new Error('recipient identity binding does not verify');
    return sealToXwing(
        fromB64(recipient.xwingPub),
        KEY_ENVELOPE,
        wrapAd(recipient.publicKeyId, scope),
        fromB64(keyB64),
    );
}

/** Open a key sealed to my identity for `scope` (throws on a foreign, moved or damaged envelope). */
export function openSealedKey(envelopeB64: string, me: Identity, scope: string): string {
    return b64(openFromXwing(envelopeB64, me.xwingSeed, KEY_ENVELOPE, wrapAd(me.publicKeyId, scope)));
}

/**
 * Deterministically derive the call-media E2EE key from the chat's room key. Domain-separated so it
 * can never coincide with the message / attachment key; every member derives the identical key,
 * which is what LiveKit's ExternalE2EEKeyProvider needs (it HKDF-expands and ratchets it).
 */
export function deriveCallKey(roomKeyB64: string): string {
    return b64(genhash(32, concat(utf8('hushgard-call-e2ee-v1'), fromB64(roomKeyB64))));
}

// ---------------------------------------------------------------------------------------------------
// Messages

/**
 * Length buckets for message padding: coarsening the plaintext length into a few sizes reduces what
 * an observer of ciphertext length learns. Padding lives in an ignored `_p` field INSIDE the AEAD
 * plaintext, so it is transparent to readers.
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
    const padLen = padTarget(base) - base - 9; // the overhead of `,"_p":""`
    if (padLen <= 0) return payload;
    return { ...(payload as Record<string, unknown>), _p: 'A'.repeat(padLen) };
}

/** Where a message belongs and who wrote it: bound into its encryption and its signature. */
export interface MessageContext {
    /** The key version's scope (`keyScope`), or `draft:<chatId>` for a draft kept under the device's own key. */
    scope: string;
    /** The message (post, comment) id, minted by the author's app before sending. */
    messageId: string;
    authorId: string;
}

/** The v2 message transport. */
interface MessageEnvelope {
    v: 2;
    /** The author's publicKeyId: which of their keys signed it. */
    k: string;
    /** The key version it is encrypted under, when the scope has one: tells the reader which key to use. */
    e?: number;
    n: string;
    c: string;
    s: string;
}

function messageAd(ctx: MessageContext, authorKeyId: string): string {
    return `hushgard-msg-v2|${ctx.scope}|${ctx.messageId}|${ctx.authorId}|${authorKeyId}`;
}

/**
 * Encrypt and sign a message payload (any JSON) under a room key. The AEAD is bound to the scope,
 * the message id and the author, and the author's Ed25519 key signs the result: a member who holds
 * the room key still can't write as someone else, and the server can't move or re-attribute it.
 */
export function encryptMessage(
    payload: unknown,
    roomKeyB64: string,
    ctx: MessageContext,
    author: Pick<Identity, 'userId' | 'publicKeyId' | 'ed25519Priv'>,
): string {
    const s = ensure();
    if (author.userId !== ctx.authorId) throw new Error('the signing identity is not the message author');
    const ad = messageAd(ctx, author.publicKeyId);
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const plaintext = utf8(JSON.stringify(padPayload(payload)));
    const n = b64(nonce);
    const c = b64(s.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, utf8(ad), null, nonce, fromB64(roomKeyB64)));
    const version = parseKeyScope(ctx.scope)?.version;
    const env: MessageEnvelope = {
        v: 2,
        k: author.publicKeyId,
        ...(version ? { e: version } : {}),
        n,
        c,
        s: signEd25519(`${ad}|${n}|${c}`, author.ed25519Priv),
    };
    return JSON.stringify(env);
}

/** A decrypted message whose author signature is checked separately (the key may need a lookup). */
export interface OpenedMessage<T = unknown> {
    payload: T;
    /** The publicKeyId of the author key that signed it: look that key up to verify. */
    authorKeyId: string;
    signedText: string;
    signature: string;
}

function parseEnvelope(encStr: string): MessageEnvelope {
    const env = JSON.parse(encStr) as Partial<MessageEnvelope>;
    if (
        env.v !== 2 ||
        typeof env.k !== 'string' ||
        typeof env.n !== 'string' ||
        typeof env.c !== 'string' ||
        typeof env.s !== 'string' ||
        (env.e !== undefined && (!Number.isSafeInteger(env.e) || env.e < 1))
    ) {
        throw new Error('not a v2 message envelope');
    }
    return env as MessageEnvelope;
}

/** The key version a message names (null: none, as in a draft), to pick the key before opening it. */
export function messageKeyVersion(encStr: string): number | null {
    return parseEnvelope(encStr).e ?? null;
}

/** The author key id a message envelope names, without decrypting it (to fetch that key first). */
export function messageAuthorKeyId(encStr: string): string {
    return parseEnvelope(encStr).k;
}

/** Decrypt a message for `ctx` (throws when it belongs to another chat, id or author, or was altered). */
export function openMessage<T = unknown>(encStr: string, roomKeyB64: string, ctx: MessageContext): OpenedMessage<T> {
    const s = ensure();
    const env = parseEnvelope(encStr);
    // The AEAD would refuse a mismatch too; saying so here keeps a wrong key choice apart from tampering.
    if ((env.e ?? null) !== (parseKeyScope(ctx.scope)?.version ?? null)) {
        throw new Error('the message is under another key version');
    }
    const ad = messageAd(ctx, env.k);
    const pt = s.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        fromB64(env.c),
        utf8(ad),
        fromB64(env.n),
        fromB64(roomKeyB64),
    );
    return {
        payload: JSON.parse(s.to_string(pt)) as T,
        authorKeyId: env.k,
        signedText: `${ad}|${env.n}|${env.c}`,
        signature: env.s,
    };
}

/**
 * Did `author` sign this message: the key is the one the envelope names, belongs to the message's
 * author, is self-consistent, and its signature verifies.
 */
export function verifyMessageAuthor(opened: OpenedMessage, ctx: MessageContext, author: PublicIdentity): boolean {
    return (
        author.userId === ctx.authorId &&
        author.publicKeyId === opened.authorKeyId &&
        verifyIdentityBinding(author) &&
        verifyEd25519(opened.signature, opened.signedText, author.ed25519Pub)
    );
}

// ---------------------------------------------------------------------------------------------------
// Files

function fileAd(scope: string): Uint8Array {
    return utf8(`hushgard-file-v2|${scope}`);
}

/** hex BLAKE2b-32 of an encrypted blob: carried inside the signed message that references it. */
export function blobHash(blob: Uint8Array): string {
    return ensure().to_hex(genhash(32, blob));
}

/**
 * Encrypt a file (attachment, thumbnail, topic media) under the room / topic key: the blob is
 * `nonce || AEAD`, bound to the scope. Its hash goes into the (signed) message so the server can't
 * swap the blob for another one encrypted under the same key.
 */
export function encryptFile(bytes: Uint8Array, keyB64: string, scope: string): { blob: Uint8Array; hash: string } {
    const s = ensure();
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const blob = concat(
        nonce,
        s.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, fileAd(scope), null, nonce, fromB64(keyB64)),
    );
    return { blob, hash: blobHash(blob) };
}

/** Decrypt a file blob after checking it is the one the message named (throws on a mismatch). */
export function decryptFile(blob: Uint8Array, keyB64: string, scope: string, expectedHash: string): Uint8Array {
    const s = ensure();
    if (blobHash(blob) !== expectedHash) throw new Error('file does not match the hash its message carries');
    const npub = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    return s.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        blob.subarray(npub),
        fileAd(scope),
        blob.subarray(0, npub),
        fromB64(keyB64),
    );
}

// ---------------------------------------------------------------------------------------------------
// Identity backup

interface BackupPayload {
    v: 2;
    userId: string;
    ed25519Priv: string;
    xwingSeed: string;
}

function backupKey(passphrase: string, salt: Uint8Array): Uint8Array {
    const s = ensure();
    return s.crypto_pwhash(
        s.crypto_secretbox_KEYBYTES,
        passphrase,
        salt,
        s.crypto_pwhash_OPSLIMIT_MODERATE,
        s.crypto_pwhash_MEMLIMIT_MODERATE,
        s.crypto_pwhash_ALG_ARGON2ID13,
    );
}

/** The identity's secrets as the bytes a backup and a hand-over to another device protect. */
function identitySecrets(id: Identity): Uint8Array {
    const payload: BackupPayload = { v: 2, userId: id.userId, ed25519Priv: id.ed25519Priv, xwingSeed: id.xwingSeed };
    return utf8(JSON.stringify(payload));
}

function identityFromSecretBytes(bytes: Uint8Array): Identity {
    const parsed = JSON.parse(ensure().to_string(bytes)) as BackupPayload;
    return identityFromSecrets(parsed.userId, fromB64(parsed.ed25519Priv), fromB64(parsed.xwingSeed));
}

/** Encrypt the identity's secrets under a passphrase (Argon2id + secretbox) -> backup string. */
export function backupIdentity(passphrase: string, id: Identity): string {
    const s = ensure();
    const salt = s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
    const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
    const ct = s.crypto_secretbox_easy(identitySecrets(id), nonce, backupKey(passphrase, salt));
    return JSON.stringify({ v: 2, alg: 'argon2id', salt: b64(salt), nonce: b64(nonce), ct: b64(ct) });
}

/** Restore an identity from a passphrase-protected backup (throws on a wrong passphrase or format). */
export function restoreIdentity(passphrase: string, backupStr: string): Identity {
    const s = ensure();
    const blob = JSON.parse(backupStr) as { v?: number; salt: string; nonce: string; ct: string };
    if (blob.v !== 2) throw new Error('not a v2 identity backup');
    const pt = s.crypto_secretbox_open_easy(
        fromB64(blob.ct),
        fromB64(blob.nonce),
        backupKey(passphrase, fromB64(blob.salt)),
    );
    return identityFromSecretBytes(pt);
}

// ---------------------------------------------------------------------------------------------------
// Identity hand-over: an existing device gives the identity to a new one

const LINK_ENVELOPE: EnvelopeKind = {
    version: 0x01,
    label: 'hushgard-identity-link-v1',
    name: 'an identity link envelope',
};
const LINK_QR_PREFIX = 'hushgard-link-v1';
const LINK_CODE_LABEL = 'hushgard-identity-link-code-v1';
const LINK_KEY_LABEL = 'hushgard-identity-link-key-v1';
const LINK_KEY_HASH = /^[0-9a-f]{64}$/;
/** Crockford base32: no I, L, O or U, so a code read off one screen and typed on another can't be misread. */
const LINK_CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const LINK_CODE_LENGTH = 16;
const LINK_ID = /^[A-Za-z0-9-]{1,64}$/;

/** The one-time key pair of a new device waiting for the identity. `seed` never leaves that device. */
export interface IdentityLinkKeys {
    /** X-Wing public key, base64: shown to the existing device and posted to the relay. */
    publicKey: string;
    seed: string;
}

export function generateIdentityLinkKeys(): IdentityLinkKeys {
    const s = ensure();
    const seed = s.randombytes_buf(s.crypto_kem_xwing_SEEDBYTES);
    return { publicKey: b64(s.crypto_kem_xwing_seed_keypair(seed).publicKey), seed: b64(seed) };
}

function linkPublicKey(publicKeyB64: string): Uint8Array {
    const raw = fromB64(publicKeyB64);
    if (raw.length !== ensure().crypto_kem_xwing_PUBLICKEYBYTES) throw new Error('not an X-Wing public key');
    return raw;
}

/**
 * The 16 characters that stand for a link's public key where no camera can scan it: 80 bits of its
 * hash, so whoever relays the key can't find another one with the same code.
 */
export function identityLinkCode(publicKeyB64: string): string {
    const digest = genhash(32, concat(utf8(LINK_CODE_LABEL), linkPublicKey(publicKeyB64)));
    let code = '';
    let buffer = 0;
    let bits = 0;
    for (const byte of digest) {
        buffer = ((buffer << 8) | byte) & 0xfff;
        bits += 8;
        while (bits >= 5 && code.length < LINK_CODE_LENGTH) {
            bits -= 5;
            code += LINK_CODE_ALPHABET[(buffer >> bits) & 31];
        }
    }
    return code;
}

/** Does the code a person typed stand for this public key: case, spaces, hyphens and O / I / L forgiven. */
export function matchesIdentityLinkCode(typed: string, publicKeyB64: string): boolean {
    const code = typed.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
    return code === identityLinkCode(publicKeyB64);
}

function linkKeyHash(publicKeyB64: string): string {
    return ensure().to_hex(genhash(32, concat(utf8(LINK_KEY_LABEL), linkPublicKey(publicKeyB64))));
}

/**
 * What the new device's QR code holds: the link id and a hash of its public key. The key itself (1,216 bytes) would
 * make a code too dense to scan off a phone screen; the existing device takes the key from the relay and checks it
 * against the hash, so the relay still can't put its own key in that place.
 */
export function identityLinkQrText(linkId: string, publicKeyB64: string): string {
    if (!LINK_ID.test(linkId)) throw new Error('not a device link id');
    return `${LINK_QR_PREFIX}|${linkId}|${linkKeyHash(publicKeyB64)}`;
}

/** The link a scanned QR code names, or null when it is not a Hushgard device link. */
export function parseIdentityLinkQr(text: string): { linkId: string; keyHash: string } | null {
    const [prefix, linkId, keyHash, ...rest] = text.split('|');
    if (prefix !== LINK_QR_PREFIX || !linkId || !LINK_ID.test(linkId) || rest.length) return null;
    if (!keyHash || !LINK_KEY_HASH.test(keyHash)) return null;
    return { linkId, keyHash };
}

/** Is `publicKeyB64` the key a scanned QR code named (compared in constant time). */
export function matchesIdentityLinkQr(scanned: { keyHash: string }, publicKeyB64: string): boolean {
    let actual: string;
    try {
        actual = linkKeyHash(publicKeyB64);
    } catch {
        return false;
    }
    if (!LINK_KEY_HASH.test(scanned.keyHash)) return false;
    const s = ensure();
    return s.memcmp(s.from_hex(scanned.keyHash), s.from_hex(actual));
}

function linkAd(linkId: string, userId: string): Uint8Array {
    if (!LINK_ID.test(linkId)) throw new Error('not a device link id');
    return utf8(`${LINK_ENVELOPE.label}|${linkId}|${userId}`);
}

/**
 * Seal my identity's secrets to the new device's one-time key, bound to the link and the account.
 * `publicKeyB64` must be the one scanned from the new device's screen, or one that matches the code
 * typed from it: a key taken from the relay unchecked could be anyone's.
 */
export function sealIdentityForLink(identity: Identity, linkId: string, publicKeyB64: string): string {
    return sealToXwing(
        linkPublicKey(publicKeyB64),
        LINK_ENVELOPE,
        linkAd(linkId, identity.userId),
        identitySecrets(identity),
    );
}

/**
 * Open the identity an existing device sealed to this one. Anyone who knows the public key can seal
 * something to it, so the identity is taken only when it is this account's and its `publicKeyId` is
 * the one the key directory publishes (checked with key transparency by the caller). Throws otherwise.
 */
export function openLinkedIdentity(
    envelopeB64: string,
    keys: Pick<IdentityLinkKeys, 'seed'>,
    expected: { linkId: string; userId: string; publicKeyId: string },
): Identity {
    const secrets = openFromXwing(envelopeB64, keys.seed, LINK_ENVELOPE, linkAd(expected.linkId, expected.userId));
    const identity = identityFromSecretBytes(secrets);
    if (identity.userId !== expected.userId || identity.publicKeyId !== expected.publicKeyId) {
        throw new Error('not the identity this account publishes');
    }
    return identity;
}

// ---------------------------------------------------------------------------------------------------
// Device endorsement: the identity vouches for a device's MLS key

const DEVICE_LABEL = 'hushgard-mls-device-v1';

/** One device's MLS signature key, as an endorsement names it. */
export interface MlsDevice {
    userId: string;
    orgId: string;
    deviceId: string;
    /** The MLS signature public key: the raw uncompressed P-256 point (65 bytes), base64. */
    sigPub: string;
}

export interface DeviceEndorsement {
    /** Which identity key signed. */
    publicKeyId: string;
    /** ISO-8601. */
    issuedAt: string;
    signature: string;
}

/** The exact text the identity signs for a device. */
export function deviceEndorsementText(device: MlsDevice, issuedAt: string): string {
    const point = fromB64(device.sigPub);
    if (point.length !== 65 || point[0] !== 0x04) throw new Error('not an uncompressed P-256 public key');
    const { userId, orgId, deviceId } = device;
    if ([userId, orgId, deviceId, issuedAt].some((part) => !part || part.includes('|'))) {
        throw new Error('not a device endorsement field');
    }
    const s = ensure();
    const keyHash = s.to_hex(s.crypto_hash_sha256(point));
    return `${DEVICE_LABEL}|${userId}|${orgId}|${deviceId}|${keyHash}|${issuedAt}`;
}

/** Endorse one of my devices: only a device that holds the identity can. */
export function signDeviceEndorsement(
    device: MlsDevice,
    identity: Pick<Identity, 'userId' | 'publicKeyId' | 'ed25519Priv'>,
    issuedAt: string = new Date().toISOString(),
): DeviceEndorsement {
    if (identity.userId !== device.userId) throw new Error('an identity endorses only its own devices');
    return {
        publicKeyId: identity.publicKeyId,
        issuedAt,
        signature: signEd25519(deviceEndorsementText(device, issuedAt), identity.ed25519Priv),
    };
}

/**
 * Did the device's owner endorse exactly this key: `identity` is the user's current published key
 * (checked with key transparency and not held as changed by the caller), and `device.sigPub` is the
 * key of the leaf or KeyPackage being admitted, not one a directory lists next to it.
 */
export function verifyDeviceEndorsement(
    endorsement: DeviceEndorsement,
    device: MlsDevice,
    identity: PublicIdentity,
): boolean {
    if (identity.userId !== device.userId || identity.publicKeyId !== endorsement.publicKeyId) return false;
    if (!verifyIdentityBinding(identity)) return false;
    let text: string;
    try {
        text = deviceEndorsementText(device, endorsement.issuedAt);
    } catch {
        return false;
    }
    return verifyEd25519(endorsement.signature, text, identity.ed25519Pub);
}

// ---------------------------------------------------------------------------------------------------
// Safety numbers

function safetyFingerprint(k: PublicIdentity): Uint8Array {
    return genhash(32, concat(utf8('hushgard-safety-v2'), utf8(k.userId), fromB64(k.ed25519Pub), fromB64(k.xwingPub)));
}

/**
 * Safety number of two people: 30 digits covering both of their keys (signing and key-receiving),
 * the same whichever side computes it. Equal numbers on both screens mean nobody swapped a key.
 */
export function safetyNumber(mine: PublicIdentity, theirs: PublicIdentity): string {
    const s = ensure();
    const a = safetyFingerprint(mine);
    const b = safetyFingerprint(theirs);
    const [x, y] = s.compare(a, b) <= 0 ? [a, b] : [b, a];
    const digest = genhash(30, concat(x, y));
    let out = '';
    for (let i = 0; i < digest.length; i += 1) out += (digest[i]! % 10).toString();
    return out.replace(/(\d{5})(?=\d)/g, '$1 ');
}
