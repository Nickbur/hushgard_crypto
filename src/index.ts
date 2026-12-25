import _sodium from 'libsodium-wrappers-sumo';

/**
 * Hushgard Crypto v2: the core primitives and wire formats (byte-level spec: PROTOCOL.md).
 * Used by the Hushgard apps and by the node's AI worker. Vetted primitives via libsodium only:
 *  - Identity: Ed25519 for signing + an X-Wing key pair (ML-KEM-768 + X25519) for receiving keys,
 *    the X-Wing key signed by the Ed25519 key (`keySig`) so neither can be swapped alone.
 *  - Per-room key: XChaCha20-Poly1305 AEAD, bound to its chat, message id and author.
 *  - Key wrapping: X-Wing encapsulation -> AEAD, bound to the recipient key and the chat or topic.
 *  - Messages are signed by their author's Ed25519 key.
 *  - Calls: a fresh key per epoch, sealed to each participant and signed by its maker. A guest by link is checked
 *    with a secret the server never sees, and admitted and handed keys under a signature of the link's own key.
 *  - Webhook bot texts are sealed to a key pair derived from the room key before the server stores them.
 *  - A bot's or bridge's key is trusted only with an org admin's signature over it (and dropped on a revocation).
 *  - Files: one AEAD blob, or for large ones a secretstream that is written and read chunk by chunk.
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

/** A 32-byte key or nothing: keyed with an empty input, BLAKE2b is the unkeyed hash anyone can compute. */
function key32(keyB64: string): Uint8Array {
    const raw = fromB64(keyB64);
    if (raw.length !== 32) throw new Error('not a 32-byte key');
    return raw;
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

/** What a versioned scope names: a version of a room key, or a key epoch of a call (`call:<callId>#<epoch>`). */
export type ScopeKind = KeyScopeKind | 'call';

/** Nine digits: far more than a chat will ever need, and short enough that every parser agrees on it. */
const MAX_KEY_VERSION = 999_999_999;

/**
 * The scope of one version of a chat's or topic's key: `chat:<id>#<version>`. A chat gets a new key version whenever
 * someone leaves it, so a person who is gone can't read what is written after. Every envelope, message and file is
 * bound to the versioned scope, so nothing moves between versions. A call's key epochs are scoped the same way.
 */
export function keyScope(kind: ScopeKind, id: string, version: number): string {
    if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
        throw new Error('a key version is a whole number from 1');
    }
    if (!id || id.includes('#') || id.includes('|')) throw new Error('not a chat, topic or call id');
    return `${kind}:${id}#${version}`;
}

const KEY_SCOPE = /^(chat|topic|call):([^#|]+)#([1-9][0-9]{0,8})$/;

/** The parts of a versioned key scope, or null for any other scope (`draft:<chatId>`, an unversioned one). */
export function parseKeyScope(scope: string): { kind: ScopeKind; id: string; version: number } | null {
    const m = KEY_SCOPE.exec(scope);
    return m ? { kind: m[1] as ScopeKind, id: m[2]!, version: Number(m[3]) } : null;
}

/** Room key statements are for chats and topics: a call key has a statement of its own, with its roster. */
function isRoomScope(scope: string): boolean {
    const kind = parseKeyScope(scope)?.kind;
    return kind === 'chat' || kind === 'topic';
}

function isCallScope(scope: string): boolean {
    return parseKeyScope(scope)?.kind === 'call';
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
    const commitment = ensure().to_hex(genhash(32, utf8(ROOM_KEY_LABEL), key32(keyB64)));
    return `${ROOM_KEY_LABEL}|${scope}|${commitment}|${by}|${k}|${h}`;
}

/** Sign a key version as its maker. `rosterHead` lets readers check the maker was a member at that point. */
export function signRoomKey(
    keyB64: string,
    scope: string,
    maker: Pick<Identity, 'userId' | 'publicKeyId' | 'ed25519Priv'>,
    rosterHead = '',
): RoomKeyStatement {
    if (!isRoomScope(scope)) throw new Error('a key statement needs a versioned scope of a chat or topic');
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
    if (!isRoomScope(scope)) return false;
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
        isCallScope(scope) ? key32(keyB64) : fromB64(keyB64),
    );
}

/** Open a key sealed to my identity for `scope` (throws on a foreign, moved or damaged envelope). */
export function openSealedKey(envelopeB64: string, me: Identity, scope: string): string {
    const key = b64(openFromXwing(envelopeB64, me.xwingSeed, KEY_ENVELOPE, wrapAd(me.publicKeyId, scope)));
    // A call key feeds a keyed hash (`callFrameKey`), so its sender doesn't get to choose its length.
    if (isCallScope(scope)) key32(key);
    return key;
}

/**
 * The earlier call key of regular chats, derived from the chat's room key and so the same for the chat's whole life.
 * Calls now take a fresh key per epoch (`generateCallKey`), and a call with epoch keys never falls back to this one:
 * a person who joins or leaves a call doesn't keep its key.
 */
export function deriveCallKey(roomKeyB64: string): string {
    return b64(genhash(32, concat(utf8('hushgard-call-e2ee-v1'), fromB64(roomKeyB64))));
}

// ---------------------------------------------------------------------------------------------------
// One-time X-Wing keys, and the ids that go into signed and bound texts

function oneTimeXwingKeys(): { publicKey: string; seed: string } {
    const s = ensure();
    const seed = s.randombytes_buf(s.crypto_kem_xwing_SEEDBYTES);
    return { publicKey: b64(s.crypto_kem_xwing_seed_keypair(seed).publicKey), seed: b64(seed) };
}

function xwingPublicKey(publicKeyB64: string): Uint8Array {
    const raw = fromB64(publicKeyB64);
    if (raw.length !== ensure().crypto_kem_xwing_PUBLICKEYBYTES) throw new Error('not an X-Wing public key');
    return raw;
}

/** Printable ASCII, so that every language sorts and encodes it the same way. */
const ASCII = /^[!-~]+$/;

/** An id that separates parts of a text or roster entry can't hold a separator, or two texts could read alike. */
function checkId(id: string): string {
    if (!ASCII.test(id) || /[|:]/.test(id)) throw new Error('not an id');
    return id;
}

function hashHex(bytes: Uint8Array): string {
    return ensure().to_hex(genhash(32, bytes));
}

/** Crockford base32: no I, L, O or U, so a code read off one screen and typed on another can't be misread. */
const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CODE_LENGTH = 16;

/**
 * 80 bits of a digest as 16 characters a person can compare. No fewer: a code that stands for a public key must be
 * out of reach of someone who makes key pairs until one matches.
 */
function code16(digest: Uint8Array): string {
    let code = '';
    let buffer = 0;
    let bits = 0;
    for (const byte of digest) {
        buffer = ((buffer << 8) | byte) & 0xfff;
        bits += 8;
        while (bits >= 5 && code.length < CODE_LENGTH) {
            bits -= 5;
            code += CODE_ALPHABET[(buffer >> bits) & 31];
        }
    }
    return code;
}

// ---------------------------------------------------------------------------------------------------
// Call epoch keys: a fresh key whenever someone joins or leaves a call

const CALL_KEY_LABEL = 'hushgard-call-key-v1';
const CALL_FRAME_LABEL = 'hushgard-call-frame-v1';

/** A fresh key for one epoch of a call, base64 32 bytes. */
export function generateCallKey(): string {
    return b64(ensure().randombytes_buf(32));
}

/** A participant with an account, as the roster of a call epoch names them. */
export function callRosterEntryForMember(member: Pick<PublicIdentity, 'userId' | 'publicKeyId'>): string {
    return `${checkId(member.userId)}:${checkId(member.publicKeyId)}`;
}

/** A guest, named by the id of their join and a hash of the public key call keys are sealed to. */
export function callRosterEntryForGuest(guestId: string, xwingPubB64: string): string {
    return `guest:${checkId(guestId)}:${hashHex(xwingPublicKey(xwingPubB64))}`;
}

/** One hash for who is in a call epoch, whatever order or how often the entries are listed. */
export function callRosterHash(entries: string[]): string {
    if (!entries.every((entry) => ASCII.test(entry))) throw new Error('not a call roster entry');
    return hashHex(utf8([...new Set(entries)].sort().join('\n')));
}

/** Who made a call epoch key and for whom: without it a server could hand everyone a key of its own. */
export interface CallKeyStatement {
    /** The participant who made this epoch key. */
    by: string;
    /** Their publicKeyId: which key signed. */
    k: string;
    /** `callRosterHash` of the participants the key was made for. */
    r: string;
    s: string;
}

const ROSTER_HASH = /^[0-9a-f]{64}$/;

function callKeyStatementText(scope: string, keyB64: string, by: string, k: string, r: string): string {
    const commitment = ensure().to_hex(genhash(32, utf8(CALL_KEY_LABEL), key32(keyB64)));
    return `${CALL_KEY_LABEL}|${scope}|${commitment}|${by}|${k}|${r}`;
}

/** Sign an epoch key as its maker, for the roster it is sealed to. */
export function signCallKey(
    keyB64: string,
    scope: string,
    maker: Pick<Identity, 'userId' | 'publicKeyId' | 'ed25519Priv'>,
    rosterHash: string,
): CallKeyStatement {
    if (!isCallScope(scope)) throw new Error('a call key statement needs a call scope');
    if (!ROSTER_HASH.test(rosterHash)) throw new Error('not a call roster hash');
    const text = callKeyStatementText(scope, keyB64, maker.userId, maker.publicKeyId, rosterHash);
    return { by: maker.userId, k: maker.publicKeyId, r: rosterHash, s: signEd25519(text, maker.ed25519Priv) };
}

/** Did `maker` sign exactly this key for this scope and the roster the statement names. */
export function verifyCallKey(
    statement: CallKeyStatement,
    keyB64: string,
    scope: string,
    maker: PublicIdentity,
): boolean {
    if (!isCallScope(scope)) return false;
    return (
        maker.userId === statement.by &&
        maker.publicKeyId === statement.k &&
        verifyIdentityBinding(maker) &&
        verifyEd25519(
            statement.s,
            callKeyStatementText(scope, keyB64, statement.by, statement.k, statement.r),
            maker.ed25519Pub,
        )
    );
}

/**
 * May the reader use an opened epoch key: the statement verifies, its maker and the reader are both in the roster the
 * reader observed for this epoch, and that roster is the one the key was made for. The caller puts into `roster` only
 * participants it checked itself (PROTOCOL.md §6), and never accepts that epoch or a lower one again.
 */
export function acceptsCallKey(
    statement: CallKeyStatement,
    keyB64: string,
    scope: string,
    maker: PublicIdentity,
    roster: string[],
    me: Pick<PublicIdentity, 'userId' | 'publicKeyId'>,
): boolean {
    return (
        verifyCallKey(statement, keyB64, scope, maker) &&
        roster.includes(callRosterEntryForMember(maker)) &&
        roster.includes(callRosterEntryForMember(me)) &&
        callRosterHash(roster) === statement.r
    );
}

/**
 * What goes to LiveKit's external key provider for an epoch, as a string: web, iOS and Android derive the media key
 * from a string alike. The epoch key itself stays out of the media library.
 */
export function callFrameKey(epochKeyB64: string): string {
    return b64(genhash(32, utf8(CALL_FRAME_LABEL), key32(epochKeyB64)));
}

// ---------------------------------------------------------------------------------------------------
// Guest call links: what a link holds stays in the URL fragment, which no server receives, and a signing key
// of its own lets only the chat's members admit a guest or hand one a call key

const GUEST_LINK_LABEL = 'hushgard-guest-link-v1';
const GUEST_ADMIT_LABEL = 'hushgard-guest-admit-v1';
const GUEST_KEY_LABEL = 'hushgard-guest-key-v1';
const GUEST_CODE_LABEL = 'hushgard-guest-code-v1';
const GUEST_EVICT_LABEL = 'hushgard-guest-evict-v1';
const GUEST_ENVELOPE: EnvelopeKind = {
    version: 0x03,
    label: 'hushgard-guest-key-wrap-v1',
    name: 'a guest key envelope',
};

/** A guest link as the chat's members hold it. A guest gets the first two, from the fragment. */
export interface GuestLink {
    /** 32 random bytes, base64url: proves that a guest holds the link. */
    secret: string;
    /** The link's Ed25519 public key, base64url: what a guest checks call key deliveries against. */
    publicKey: string;
    /** Its Ed25519 secret key, base64: signs admissions and deliveries, members only. */
    signingKey: string;
}

const toUrl = (u: Uint8Array): string => ensure().to_base64(u, _sodium.base64_variants.URLSAFE_NO_PADDING);

function fromUrl32(value: string, name: string): Uint8Array {
    const raw = ensure().from_base64(value, _sodium.base64_variants.URLSAFE_NO_PADDING);
    if (raw.length !== 32) throw new Error(`not ${name}`);
    return raw;
}

const guestLinkSecret = (secretB64url: string): Uint8Array => fromUrl32(secretB64url, 'a guest link secret');

function guestLinkFrom(secret: Uint8Array, signingSeed: Uint8Array): GuestLink {
    const pair = ensure().crypto_sign_seed_keypair(signingSeed);
    return { secret: toUrl(secret), publicKey: toUrl(pair.publicKey), signingKey: b64(pair.privateKey) };
}

export function generateGuestLink(): GuestLink {
    const s = ensure();
    return guestLinkFrom(s.randombytes_buf(32), s.randombytes_buf(32));
}

/** What goes after `#` in the link's address. */
export function guestLinkFragment(link: Pick<GuestLink, 'secret' | 'publicKey'>): string {
    return `${link.secret}.${link.publicKey}`;
}

/** The two halves of a link's fragment, or null when it is not one (cut off, retyped or another kind of link). */
export function parseGuestLinkFragment(fragment: string): Pick<GuestLink, 'secret' | 'publicKey'> | null {
    const [secret, publicKey, ...rest] = fragment.replace(/^#/, '').split('.');
    if (!secret || !publicKey || rest.length) return null;
    try {
        guestLinkSecret(secret);
        fromUrl32(publicKey, 'a guest link key');
    } catch {
        return null;
    }
    return { secret, publicKey };
}

/** One key per use of the link secret, so what the server is given for one use tells nothing about another. */
function guestLinkKey(secretB64url: string, use: 'access' | 'mac'): Uint8Array {
    return genhash(32, utf8(`${GUEST_LINK_LABEL}|${use}`), guestLinkSecret(secretB64url));
}

/** What the server stores for a link and asks of a guest before the lobby: it can't forge a join with it. */
export function guestLinkAccessToken(secretB64url: string): string {
    return ensure().to_hex(guestLinkKey(secretB64url, 'access'));
}

/** The one-time key pair of a guest's visit. `seed` never leaves the guest's browser. */
export interface GuestCallKeys {
    /** X-Wing public key, base64. */
    publicKey: string;
    seed: string;
}

export function generateGuestCallKeys(): GuestCallKeys {
    return oneTimeXwingKeys();
}

function guestJoinMac(
    secretB64url: string,
    linkId: string,
    guestId: string,
    displayName: string,
    xwingPubB64: string,
): Uint8Array {
    xwingPublicKey(xwingPubB64);
    // Only the display name may hold a separator: it sits between parts that can't, so the text reads one way.
    const text = `${checkId(linkId)}|${checkId(guestId)}|${displayName}|${xwingPubB64}`;
    return genhash(32, utf8(text), guestLinkKey(secretB64url, 'mac'));
}

/** A guest's proof that they hold the link, bound to their name and the key they want call keys sealed to. */
export function guestJoinTag(
    secretB64url: string,
    linkId: string,
    guestId: string,
    displayName: string,
    xwingPubB64: string,
): string {
    return b64(guestJoinMac(secretB64url, linkId, guestId, displayName, xwingPubB64));
}

/**
 * Check a guest's join: the server never holds the secret, so it can neither swap a guest's key or name nor add a
 * guest of its own. A guest gets call keys only with an admission too (`verifyGuestAdmission`). False on anything
 * malformed.
 */
export function verifyGuestJoinTag(
    tagB64: string,
    secretB64url: string,
    linkId: string,
    guestId: string,
    displayName: string,
    xwingPubB64: string,
): boolean {
    const s = ensure();
    let expected: Uint8Array;
    let actual: Uint8Array;
    try {
        expected = guestJoinMac(secretB64url, linkId, guestId, displayName, xwingPubB64);
        actual = fromB64(tagB64);
    } catch {
        return false;
    }
    return actual.length === expected.length && s.memcmp(actual, expected);
}

/**
 * The code of a guest's key, shown by the guest's page and in the host's lobby. A link is a bearer secret: whoever
 * holds it can, with the server's help, put a key of their own under a waiting guest's name, and comparing the codes
 * over a channel the server doesn't carry is how a host catches that.
 */
export function guestKeyCode(linkId: string, guestId: string, guestPublicKeyB64: string): string {
    xwingPublicKey(guestPublicKeyB64);
    return code16(genhash(32, utf8(`${GUEST_CODE_LABEL}|${checkId(linkId)}|${checkId(guestId)}|${guestPublicKeyB64}`)));
}

/** A guest of one call, as an admission or an eviction names them. */
export interface GuestInCall {
    callId: string;
    linkId: string;
    guestId: string;
}

/** One guest let into one call. */
export interface GuestAdmission extends GuestInCall {
    /** The X-Wing public key of the guest's join, base64. */
    guestPublicKey: string;
    /** The name the host saw when they let the guest in. */
    displayName: string;
}

function guestAdmissionText({ callId, linkId, guestId, guestPublicKey, displayName }: GuestAdmission): string {
    const keyHash = hashHex(xwingPublicKey(guestPublicKey));
    const ids = `${checkId(callId)}|${checkId(linkId)}|${checkId(guestId)}`;
    return `${GUEST_ADMIT_LABEL}|${ids}|${keyHash}|${hashHex(utf8(displayName))}`;
}

/** Sign a guest into a call, as the host who lets them in from the lobby. */
export function signGuestAdmission(admission: GuestAdmission, signingKeyB64: string): string {
    return signEd25519(guestAdmissionText(admission), signingKeyB64);
}

/** Did the link's signing key sign this text. False on anything malformed, the text's own parts included. */
function signedByLink(signatureB64: string, text: () => string, linkPublicKeyB64url: string): boolean {
    let signed: string;
    let publicKey: string;
    try {
        signed = text();
        publicKey = b64(fromUrl32(linkPublicKeyB64url, 'a guest link key'));
    } catch {
        return false;
    }
    return verifyEd25519(signatureB64, signed, publicKey);
}

/**
 * Did a holder of the link's signing key let this guest into this call. The lobby alone is the server's word.
 * `linkPublicKeyB64url` is that of a link record opened with `openGuestLink`.
 */
export function verifyGuestAdmission(
    signatureB64: string,
    admission: GuestAdmission,
    linkPublicKeyB64url: string,
): boolean {
    return signedByLink(signatureB64, () => guestAdmissionText(admission), linkPublicKeyB64url);
}

function guestEvictionText({ callId, linkId, guestId }: GuestInCall): string {
    return `${GUEST_EVICT_LABEL}|${checkId(callId)}|${checkId(linkId)}|${checkId(guestId)}`;
}

/** Take a guest out of a call for good: their admission alone would hold for every later epoch. */
export function signGuestEviction(guest: GuestInCall, signingKeyB64: string): string {
    return signEd25519(guestEvictionText(guest), signingKeyB64);
}

/** Once this verifies, no key of this call is sealed to the guest again, whatever their admission says. */
export function verifyGuestEviction(signatureB64: string, guest: GuestInCall, linkPublicKeyB64url: string): boolean {
    return signedByLink(signatureB64, () => guestEvictionText(guest), linkPublicKeyB64url);
}

/** A call epoch key on its way to a guest. */
export interface GuestKeyDelivery {
    envelope: string;
    /** By the link's signing key: a guest takes no key without it. */
    signature: string;
}

function guestWrapAd(xwingPub: Uint8Array, scope: string): Uint8Array {
    if (!isCallScope(scope)) throw new Error('a guest is given call keys only');
    return utf8(`${GUEST_ENVELOPE.label}|guest:${hashHex(xwingPub)}|${scope}`);
}

function guestDeliveryText(scope: string, guestId: string, envelopeB64: string): string {
    return `${GUEST_KEY_LABEL}|${scope}|${checkId(guestId)}|${hashHex(fromB64(envelopeB64))}`;
}

/**
 * Seal a call epoch key to a guest whose join tag and admission verified and who wasn't evicted, and sign the delivery
 * with the link's signing key: anyone can seal to a public key, so the signature is what tells the guest a member
 * sent it.
 */
export function sealKeyToGuest(
    epochKeyB64: string,
    guest: { guestId: string; publicKey: string },
    scope: string,
    signingKeyB64: string,
): GuestKeyDelivery {
    const xwingPub = xwingPublicKey(guest.publicKey);
    const envelope = sealToXwing(xwingPub, GUEST_ENVELOPE, guestWrapAd(xwingPub, scope), key32(epochKeyB64));
    return { envelope, signature: signEd25519(guestDeliveryText(scope, guest.guestId, envelope), signingKeyB64) };
}

/** A guest opens an epoch key: one signed with the key of their link, sealed to them, for this epoch. */
export function openGuestSealedKey(
    delivery: GuestKeyDelivery,
    keys: GuestCallKeys,
    guestId: string,
    scope: string,
    linkPublicKeyB64url: string,
): string {
    const ad = guestWrapAd(xwingPublicKey(keys.publicKey), scope);
    const linkKey = b64(fromUrl32(linkPublicKeyB64url, 'a guest link key'));
    if (!verifyEd25519(delivery.signature, guestDeliveryText(scope, guestId, delivery.envelope), linkKey)) {
        throw new Error('the key is not signed for this guest by a member of the link');
    }
    const key = b64(openFromXwing(delivery.envelope, keys.seed, GUEST_ENVELOPE, ad));
    key32(key);
    return key;
}

function guestLinkAd(chatScope: string, linkId: string, linkPublicKeyB64url: string): Uint8Array {
    if (parseKeyScope(chatScope)?.kind !== 'chat') throw new Error('a guest link belongs to a chat key version');
    return utf8(`${GUEST_LINK_LABEL}|${chatScope}|${checkId(linkId)}|${linkPublicKeyB64url}`);
}

/** Keep a link for the chat's members, under the room key: each of their devices can then admit and check guests. */
export function sealGuestLink(link: GuestLink, roomKeyB64: string, chatScope: string, linkId: string): string {
    const s = ensure();
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    // The first half of an Ed25519 secret key is its seed.
    const material = concat(guestLinkSecret(link.secret), fromB64(link.signingKey).subarray(0, 32));
    const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
        material,
        guestLinkAd(chatScope, linkId, link.publicKey),
        null,
        nonce,
        fromB64(roomKeyB64),
    );
    return b64(concat(nonce, ct));
}

/**
 * Open a link record. Pass the newest chat key version you hold: a link dies when the chat's key moves on, since
 * whoever left still knows what was in it.
 */
export function openGuestLink(
    sealedB64: string,
    roomKeyB64: string,
    chatScope: string,
    linkId: string,
    linkPublicKeyB64url: string,
): GuestLink {
    const s = ensure();
    const sealed = fromB64(sealedB64);
    const npub = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    const material = s.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        sealed.subarray(npub),
        guestLinkAd(chatScope, linkId, linkPublicKeyB64url),
        sealed.subarray(0, npub),
        fromB64(roomKeyB64),
    );
    if (material.length !== 64) throw new Error('not a guest link record');
    const link = guestLinkFrom(material.subarray(0, 32), material.subarray(32));
    if (link.publicKey !== linkPublicKeyB64url) throw new Error('the link record holds another key');
    return link;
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
// Streamed files: written and read one chunk at a time, so memory stays at about one chunk

/** Plaintext bytes in every chunk of a streamed file but the last, which holds what is left. */
export const FILE_STREAM_CHUNK = 4 * 1024 * 1024;

export interface FileEncryptor {
    /** The secretstream header, base64: the message that names the file carries it. */
    header: string;
    /** The next part. Every chunk but the last is exactly the chunk size; only an empty file has an empty chunk. */
    push(chunk: Uint8Array, last: boolean): Uint8Array;
    /** hex BLAKE2b-32(header || every part), there once the last chunk is in. */
    hash(): string;
}

export interface FileDecryptor {
    /**
     * The plaintext of the next part, in order. It is NOT yet known to be the file the message names: nothing
     * may be shown, parsed or handed on before `final()` passed, and on a throw it must be discarded.
     */
    push(part: Uint8Array): Uint8Array;
    /** Throws unless every part was read and they hash to what the message carries. */
    final(): void;
}

/** Checks downloaded parts against their message before anything is decrypted. */
export interface FileHashCheck {
    /** The next part as stored, in order. */
    push(part: Uint8Array): void;
    /** Throws unless these are exactly the parts the message names. */
    final(): void;
}

/** A key for one file. High-security chats have no room key, so each of their files gets its own. */
export function newFileKey(): string {
    return b64(ensure().crypto_secretstream_xchacha20poly1305_keygen());
}

function fileStreamAd(scope: string): Uint8Array {
    return utf8(`hushgard-file-v3|${scope}`);
}

function checkChunkSize(chunkSize: number): void {
    if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > FILE_STREAM_CHUNK) {
        throw new Error('not a chunk size for a streamed file');
    }
}

/** The running hash of a stream, started over its header. */
function streamDigest(header: Uint8Array) {
    const s = ensure();
    const state = s.crypto_generichash_init(null, 32);
    s.crypto_generichash_update(state, header);
    return {
        add: (part: Uint8Array): void => s.crypto_generichash_update(state, part),
        /** Frees the state, so it is called once. */
        hex: (): string => s.to_hex(s.crypto_generichash_final(state, 32)),
    };
}

/** Every part but the last holds a whole chunk, and only the single part of an empty file holds nothing. */
function partFits(length: number, index: number, parts: number, chunkSize: number): boolean {
    const size = length - ensure().crypto_secretstream_xchacha20poly1305_ABYTES;
    return index === parts - 1 ? size <= chunkSize && size >= (index === 0 ? 0 : 1) : size === chunkSize;
}

function streamHeader(headerB64: string, parts: number): Uint8Array {
    if (!Number.isSafeInteger(parts) || parts < 1) throw new Error('a streamed file has at least one part');
    const header = fromB64(headerB64);
    if (header.length !== ensure().crypto_secretstream_xchacha20poly1305_HEADERBYTES) {
        throw new Error('not a streamed file header');
    }
    return header;
}

/**
 * Encrypt a file chunk by chunk under a room / topic key or a key of its own (`newFileKey`), bound to the
 * scope. Each part is stored as its own object; the signed message carries the header, the hash, the number
 * of parts and the chunk size.
 */
export function createFileEncryptor(keyB64: string, scope: string, chunkSize = FILE_STREAM_CHUNK): FileEncryptor {
    const s = ensure();
    checkChunkSize(chunkSize);
    const { state, header } = s.crypto_secretstream_xchacha20poly1305_init_push(key32(keyB64));
    const digest = streamDigest(header);
    const ad = fileStreamAd(scope);
    let parts = 0;
    let hash: string | null = null;
    return {
        header: b64(header),
        push(chunk, last) {
            if (hash !== null) throw new Error('the last chunk of this file is already in');
            if (chunk.length > chunkSize || (!last && chunk.length !== chunkSize)) {
                throw new Error('every chunk but the last is exactly the chunk size, and none is larger');
            }
            if (chunk.length === 0 && parts > 0) throw new Error('only an empty file has an empty chunk');
            const part = s.crypto_secretstream_xchacha20poly1305_push(
                state,
                chunk,
                ad,
                last
                    ? s.crypto_secretstream_xchacha20poly1305_TAG_FINAL
                    : s.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
            );
            digest.add(part);
            parts += 1;
            if (last) hash = digest.hex();
            return part;
        },
        hash() {
            if (hash === null) throw new Error('the file hash is known once the last chunk is in');
            return hash;
        },
    };
}

/**
 * Read a streamed file part by part, given what its message carries. The stream itself refuses an altered,
 * moved or reordered part; the final tag refuses a shortened one. The hash is what ties the parts to this
 * message (whoever holds the key can write another valid stream under the same header), and it can only be
 * checked at the end: see `FileDecryptor.push`.
 */
export function createFileDecryptor(
    keyB64: string,
    scope: string,
    headerB64: string,
    expectedHash: string,
    parts: number,
    chunkSize = FILE_STREAM_CHUNK,
): FileDecryptor {
    const s = ensure();
    checkChunkSize(chunkSize);
    const header = streamHeader(headerB64, parts);
    const state = s.crypto_secretstream_xchacha20poly1305_init_pull(header, key32(keyB64));
    const digest = streamDigest(header);
    const ad = fileStreamAd(scope);
    let read = 0;
    let closed = false;

    /** Closed until the step succeeds: nothing that follows a refused part can be trusted. */
    const enter = (): void => {
        if (closed) throw new Error('this file decryptor is finished');
        closed = true;
    };

    return {
        push(part) {
            enter();
            if (read === parts) throw new Error('more parts than its message names');
            const last = read === parts - 1;
            if (!partFits(part.length, read, parts, chunkSize)) throw new Error('a file part has the wrong size');
            const opened = s.crypto_secretstream_xchacha20poly1305_pull(state, part, ad);
            if (!opened) throw new Error('a file part was altered, moved or is under another chat or key');
            const tag = last
                ? s.crypto_secretstream_xchacha20poly1305_TAG_FINAL
                : s.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
            if (opened.tag !== tag) {
                throw new Error(last ? 'the file is cut short' : 'the file ends before its last part');
            }
            digest.add(part);
            read += 1;
            closed = false;
            return opened.message;
        },
        final() {
            enter();
            if (read !== parts) throw new Error('file parts are missing');
            if (digest.hex() !== expectedHash) throw new Error('file does not match the hash its message carries');
        },
    };
}

/**
 * The hash of a streamed file needs no key, so whoever already holds every part can check them all first and
 * decrypt nothing that isn't the file the message names.
 */
export function createFileHashCheck(
    headerB64: string,
    expectedHash: string,
    parts: number,
    chunkSize = FILE_STREAM_CHUNK,
): FileHashCheck {
    checkChunkSize(chunkSize);
    const digest = streamDigest(streamHeader(headerB64, parts));
    let read = 0;
    let closed = false;

    /** Closed until the step succeeds, as the decryptor is. */
    const enter = (): void => {
        if (closed) throw new Error('this file check is finished');
        closed = true;
    };

    return {
        push(part) {
            enter();
            if (read === parts) throw new Error('more parts than its message names');
            if (!partFits(part.length, read, parts, chunkSize)) throw new Error('a file part has the wrong size');
            digest.add(part);
            read += 1;
            closed = false;
        },
        final() {
            enter();
            if (read !== parts) throw new Error('file parts are missing');
            if (digest.hex() !== expectedHash) throw new Error('file does not match the hash its message carries');
        },
    };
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
const LINK_ID = /^[A-Za-z0-9-]{1,64}$/;

/** The one-time key pair of a new device waiting for the identity. `seed` never leaves that device. */
export interface IdentityLinkKeys {
    /** X-Wing public key, base64: shown to the existing device and posted to the relay. */
    publicKey: string;
    seed: string;
}

export function generateIdentityLinkKeys(): IdentityLinkKeys {
    return oneTimeXwingKeys();
}

/**
 * The 16 characters that stand for a link's public key where no camera can scan it: 80 bits of its
 * hash, so whoever relays the key can't find another one with the same code.
 */
export function identityLinkCode(publicKeyB64: string): string {
    return code16(genhash(32, concat(utf8(LINK_CODE_LABEL), xwingPublicKey(publicKeyB64))));
}

/** Does the code a person typed stand for this public key: case, spaces, hyphens and O / I / L forgiven. */
export function matchesIdentityLinkCode(typed: string, publicKeyB64: string): boolean {
    const code = typed.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
    return code === identityLinkCode(publicKeyB64);
}

function linkKeyHash(publicKeyB64: string): string {
    return ensure().to_hex(genhash(32, concat(utf8(LINK_KEY_LABEL), xwingPublicKey(publicKeyB64))));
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
        xwingPublicKey(publicKeyB64),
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
// Keyed service accounts: a bot or a bridge has no burakov account, so key transparency doesn't cover its key.
// An org admin signs for it instead (PROTOCOL.md §12.3), or a node could serve a key of its own in its place.

const SERVICE_ENDORSE_LABEL = 'hushgard-service-endorse-v1';
const SERVICE_REVOKE_LABEL = 'hushgard-service-revoke-v1';

export type ServiceKind = 'bot' | 'bridge';

/** A service account as an admin vouches for it. */
export interface ServiceAccount {
    orgId: string;
    serviceId: string;
    kind: ServiceKind;
    /** The name members see: a renamed service needs a new endorsement. */
    name: string;
    /** The service's own identity, made under `serviceId`. */
    publicIdentity: PublicIdentity;
}

/** The one key of one service that a revocation retires. */
export interface RevokedServiceKey {
    orgId: string;
    serviceId: string;
    publicKeyId: string;
}

export interface ServiceEndorsement {
    /** The admin who signed. */
    by: string;
    /** Their publicKeyId: which key signed. */
    k: string;
    /** ISO-8601. */
    issuedAt: string;
    s: string;
}

export interface ServiceRevocation {
    by: string;
    k: string;
    /** ISO-8601. */
    revokedAt: string;
    s: string;
}

type AdminSigner = Pick<Identity, 'userId' | 'publicKeyId' | 'ed25519Priv'>;

function assertServiceFields(parts: string[]): void {
    if (parts.some((part) => !part || part.includes('|'))) throw new Error('not a service field');
}

/** The exact text an admin signs for a service; throws unless the service's identity is bound to its id and keys. */
export function serviceEndorsementText(service: ServiceAccount, issuedAt: string): string {
    const { orgId, serviceId, kind, name, publicIdentity: key } = service;
    assertServiceFields([orgId, serviceId, issuedAt]);
    if (kind !== 'bot' && kind !== 'bridge') throw new Error('not a service kind');
    if (!name) throw new Error('a service has a name');
    if (key.userId !== serviceId || !verifyIdentityBinding(key)) throw new Error("not the service's identity");
    // Hashed, so a name may hold any character, the separator included.
    const nameHash = ensure().to_hex(genhash(32, utf8(name)));
    return `${SERVICE_ENDORSE_LABEL}|${orgId}|${kind}|${serviceId}|${nameHash}|${key.publicKeyId}|${key.ed25519Pub}|${key.xwingPub}|${issuedAt}`;
}

export function signServiceEndorsement(
    admin: AdminSigner,
    service: ServiceAccount,
    issuedAt: string = new Date().toISOString(),
): ServiceEndorsement {
    const text = serviceEndorsementText(service, issuedAt);
    return { by: admin.userId, k: admin.publicKeyId, issuedAt, s: signEd25519(text, admin.ed25519Priv) };
}

/** Is `signature` over `text` by exactly the admin key the record names. */
function signedByAdmin(
    record: { by: string; k: string; s: string },
    text: () => string,
    admin: PublicIdentity,
): boolean {
    if (admin.userId !== record.by || admin.publicKeyId !== record.k || !verifyIdentityBinding(admin)) return false;
    let signed: string;
    try {
        signed = text();
    } catch {
        return false;
    }
    return verifyEd25519(record.s, signed, admin.ed25519Pub);
}

/**
 * Did `admin` vouch for exactly this service and key. The caller has checked that `admin` is a current admin of
 * `service.orgId` and that this is their published key (key transparency, not held as changed), and that no
 * revocation of the key stands: a signature alone shows none of that.
 */
export function verifyServiceEndorsement(
    endorsement: ServiceEndorsement,
    service: ServiceAccount,
    admin: PublicIdentity,
): boolean {
    return signedByAdmin(endorsement, () => serviceEndorsementText(service, endorsement.issuedAt), admin);
}

function serviceRevocationText(revoked: RevokedServiceKey, revokedAt: string): string {
    const { orgId, serviceId, publicKeyId } = revoked;
    assertServiceFields([orgId, serviceId, publicKeyId, revokedAt]);
    return `${SERVICE_REVOKE_LABEL}|${orgId}|${serviceId}|${publicKeyId}|${revokedAt}`;
}

export function signServiceRevocation(
    admin: AdminSigner,
    revoked: RevokedServiceKey,
    revokedAt: string = new Date().toISOString(),
): ServiceRevocation {
    const text = serviceRevocationText(revoked, revokedAt);
    return { by: admin.userId, k: admin.publicKeyId, revokedAt, s: signEd25519(text, admin.ed25519Priv) };
}

export function verifyServiceRevocation(
    revocation: ServiceRevocation,
    revoked: RevokedServiceKey,
    admin: PublicIdentity,
): boolean {
    return signedByAdmin(revocation, () => serviceRevocationText(revoked, revocation.revokedAt), admin);
}

// ---------------------------------------------------------------------------------------------------
// Bot inbox: the server seals what a webhook sends before it stores it, and only members can open it

const BOT_INBOX_LABEL = 'hushgard-bot-inbox-v1';
const BOT_INBOX_ENVELOPE: EnvelopeKind = { version: 0x04, label: BOT_INBOX_LABEL, name: 'a bot inbox envelope' };

/** The inbox key pair of one chat key version. */
export interface BotInbox {
    /** X-Wing public key, base64: published to the server. */
    publicKey: string;
    /** The X-Wing seed, base64: every member derives it from the room key, so it is never stored or sent. */
    secretKey: string;
}

/** `<chatId>#<version>`, refusing what `keyScope` refuses. */
function botInboxName(chatId: string, version: number): string {
    keyScope('chat', chatId, version);
    return `${chatId}#${version}`;
}

export function deriveBotInbox(roomKeyB64: string, chatId: string, version: number): BotInbox {
    const s = ensure();
    const seed = genhash(32, utf8(`${BOT_INBOX_LABEL}|${botInboxName(chatId, version)}`), key32(roomKeyB64));
    return { publicKey: b64(s.crypto_kem_xwing_seed_keypair(seed).publicKey), secretKey: b64(seed) };
}

function botInboxAd(chatId: string, version: number, messageId: string, inboxPub: Uint8Array): Uint8Array {
    const name = botInboxName(chatId, version);
    return utf8(`${BOT_INBOX_LABEL}|${name}|${checkId(messageId)}|${hashHex(inboxPub)}`);
}

/** Seal one incoming text to a chat's inbox, for the message it is stored as. */
export function sealToBotInbox(
    text: string,
    inboxPubB64: string,
    chatId: string,
    version: number,
    messageId: string,
): string {
    const inboxPub = xwingPublicKey(inboxPubB64);
    return sealToXwing(inboxPub, BOT_INBOX_ENVELOPE, botInboxAd(chatId, version, messageId, inboxPub), utf8(text));
}

/** Open a bot's text as a member (throws on another chat's, version's or message's envelope, or a damaged one). */
export function openBotInbox(
    envelopeB64: string,
    roomKeyB64: string,
    chatId: string,
    version: number,
    messageId: string,
): string {
    const inbox = deriveBotInbox(roomKeyB64, chatId, version);
    const ad = botInboxAd(chatId, version, messageId, fromB64(inbox.publicKey));
    return ensure().to_string(openFromXwing(envelopeB64, inbox.secretKey, BOT_INBOX_ENVELOPE, ad));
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
