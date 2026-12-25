import { describe, it, expect, beforeAll, vi } from 'vitest';
import {
    initCrypto,
    generateIdentity,
    generateRoomKey,
    sealKeyTo,
    openSealedKey,
    encryptMessage,
    openMessage,
    verifyMessageAuthor,
    messageAuthorKeyId,
    encryptFile,
    decryptFile,
    blobHash,
    backupIdentity,
    restoreIdentity,
    safetyNumber,
    publicKeyIdFor,
    publicIdentity,
    verifyIdentityBinding,
    verifyEd25519,
    signEd25519,
    textHash,
    deriveCallKey,
    keyScope,
    parseKeyScope,
    signRoomKey,
    verifyRoomKey,
    messageKeyVersion,
    LIBRARY,
    PROTOCOL_VERSION,
    generateIdentityLinkKeys,
    identityLinkCode,
    matchesIdentityLinkCode,
    identityLinkQrText,
    parseIdentityLinkQr,
    matchesIdentityLinkQr,
    sealIdentityForLink,
    openLinkedIdentity,
    deviceEndorsementText,
    signDeviceEndorsement,
    verifyDeviceEndorsement,
    type MlsDevice,
    type Identity,
    type MessageContext,
} from './index.js';
import _sodium from 'libsodium-wrappers-sumo';
import pkg from '../package.json' with { type: 'json' };

/** The real `crypto_pwhash`, kept before any test replaces it. */
let realPwhash: typeof _sodium.crypto_pwhash | undefined;

/**
 * Argon2id at libsodium's minimum cost, for a test about the backup format or its failures rather than
 * its cost: the real cost (~0.5 s a call, more on a busy machine) is pinned once, in "derives the backup
 * key with Argon2id at the moderate cost".
 */
function atMinimumCost(): void {
    if (!vi.isMockFunction(_sodium.crypto_pwhash)) realPwhash = _sodium.crypto_pwhash.bind(_sodium);
    const pwhash = realPwhash!;
    vi.spyOn(_sodium, 'crypto_pwhash').mockImplementation(((len, password, salt, _ops, _mem, alg) =>
        pwhash(
            len,
            password,
            salt,
            _sodium.crypto_pwhash_OPSLIMIT_MIN,
            _sodium.crypto_pwhash_MEMLIMIT_MIN,
            alg,
        )) as typeof _sodium.crypto_pwhash);
}

const b64 = (u: Uint8Array) => _sodium.to_base64(u, _sodium.base64_variants.ORIGINAL);
const fromB64 = (s: string) => _sodium.from_base64(s, _sodium.base64_variants.ORIGINAL);

let alice: Identity;
let bob: Identity;

beforeAll(async () => {
    await initCrypto();
    alice = generateIdentity('alice-id');
    bob = generateIdentity('bob-id');
});

const ctx = (over: Partial<MessageContext> = {}): MessageContext => ({
    scope: 'chat:c1#1',
    messageId: 'm1',
    authorId: alice.userId,
    ...over,
});

describe('LIBRARY', () => {
    it('names this package, its exact version and its public source', () => {
        expect(LIBRARY).toEqual({
            name: pkg.name,
            version: pkg.version,
            repository: pkg.repository.url.replace(/^git\+/, '').replace(/\.git$/, ''),
        });
        expect(PROTOCOL_VERSION).toBe(2);
    });
});

describe('initCrypto', () => {
    it('refuses to work before it ran, and runs once however often it is awaited', async () => {
        vi.resetModules();
        const fresh = await import('./index.js');
        expect(() => fresh.generateRoomKey()).toThrow('call initCrypto() first');
        await Promise.all([fresh.initCrypto(), fresh.initCrypto()]);
        expect(fresh.generateRoomKey()).toHaveLength(44);
    });
});

describe('identity', () => {
    it('holds an Ed25519 pair, an X-Wing pair from a 32-byte seed, and a binding signature', () => {
        expect(alice.userId).toBe('alice-id');
        expect(fromB64(alice.ed25519Pub)).toHaveLength(32);
        expect(fromB64(alice.ed25519Priv)).toHaveLength(64);
        expect(fromB64(alice.xwingPub)).toHaveLength(1216);
        expect(fromB64(alice.xwingSeed)).toHaveLength(32);
        expect(alice.publicKeyId).toBe(publicKeyIdFor(alice.ed25519Pub, alice.xwingPub));
        expect(alice.publicKeyId).toMatch(/^[0-9a-f]{64}$/);
        expect(verifyIdentityBinding(alice)).toBe(true);
        expect(generateIdentity('alice-id').publicKeyId).not.toBe(alice.publicKeyId);
    });

    it('exposes only the public half', () => {
        expect(publicIdentity(alice)).toEqual({
            userId: alice.userId,
            ed25519Pub: alice.ed25519Pub,
            xwingPub: alice.xwingPub,
            keySig: alice.keySig,
            publicKeyId: alice.publicKeyId,
        });
    });

    it('rejects a published identity whose X-Wing key, user, signing key or id was swapped', () => {
        const mallory = generateIdentity('mallory-id');
        const swappedKem = { ...publicIdentity(alice), xwingPub: mallory.xwingPub };
        expect(verifyIdentityBinding(swappedKem)).toBe(false);
        expect(
            verifyIdentityBinding({
                ...swappedKem,
                publicKeyId: publicKeyIdFor(alice.ed25519Pub, mallory.xwingPub),
            }),
        ).toBe(false);
        expect(verifyIdentityBinding({ ...publicIdentity(alice), userId: 'bob-id' })).toBe(false);
        expect(verifyIdentityBinding({ ...publicIdentity(mallory), ed25519Pub: alice.ed25519Pub })).toBe(false);
        expect(verifyIdentityBinding({ ...publicIdentity(alice), publicKeyId: 'f'.repeat(64) })).toBe(false);
        expect(verifyIdentityBinding({ ...publicIdentity(alice), xwingPub: 'not base64!' })).toBe(false);
    });
});

describe('signatures and hashes', () => {
    it('signs and verifies text, and reports any malformed input as not verified', () => {
        const sig = signEd25519('hello', alice.ed25519Priv);
        expect(verifyEd25519(sig, 'hello', alice.ed25519Pub)).toBe(true);
        expect(verifyEd25519(sig, 'hellO', alice.ed25519Pub)).toBe(false);
        expect(verifyEd25519(sig, 'hello', bob.ed25519Pub)).toBe(false);
        expect(verifyEd25519('###', 'hello', alice.ed25519Pub)).toBe(false);
    });

    it('hashes text to 64 hex characters', () => {
        expect(textHash('a')).toMatch(/^[0-9a-f]{64}$/);
        expect(textHash('a')).not.toBe(textHash('b'));
    });
});

describe('key wrapping', () => {
    it('opens a key sealed to me for the same scope', () => {
        const key = generateRoomKey();
        const env = sealKeyTo(key, publicIdentity(bob), 'chat:c1#1');
        expect(fromB64(env)[0]).toBe(2);
        expect(fromB64(env)).toHaveLength(1 + 1120 + 24 + 32 + 16);
        expect(openSealedKey(env, bob, 'chat:c1#1')).toBe(key);
    });

    it('fails for another recipient, another scope, a damaged envelope or a non-v2 one', () => {
        const env = sealKeyTo(generateRoomKey(), publicIdentity(bob), 'chat:c1#1');
        expect(() => openSealedKey(env, alice, 'chat:c1#1')).toThrow();
        expect(() => openSealedKey(env, bob, 'chat:c2#1')).toThrow();
        const bytes = fromB64(env);
        bytes[bytes.length - 1]! ^= 1;
        expect(() => openSealedKey(b64(bytes), bob, 'chat:c1#1')).toThrow();
        expect(() => openSealedKey(b64(new Uint8Array([1, 2, 3])), bob, 'chat:c1#1')).toThrow('not a v2 key envelope');
    });

    it('refuses to seal to an identity whose binding does not verify', () => {
        const forged = { ...publicIdentity(bob), xwingPub: alice.xwingPub };
        expect(() => sealKeyTo(generateRoomKey(), forged, 'chat:c1#1')).toThrow('binding does not verify');
    });

    it('derives the same call key from the same room key, and another one from another', () => {
        const key = generateRoomKey();
        expect(deriveCallKey(key)).toBe(deriveCallKey(key));
        expect(deriveCallKey(key)).not.toBe(deriveCallKey(generateRoomKey()));
        expect(fromB64(deriveCallKey(key))).toHaveLength(32);
    });
});

describe('key versions', () => {
    it('names a version of a chat or topic key, and reads it back', () => {
        expect(keyScope('chat', 'c1', 1)).toBe('chat:c1#1');
        expect(keyScope('topic', 't9', 42)).toBe('topic:t9#42');
        expect(parseKeyScope('topic:t9#42')).toEqual({ kind: 'topic', id: 't9', version: 42 });
        expect(parseKeyScope(keyScope('chat', 'c1', 999_999_999))?.version).toBe(999_999_999);
    });

    it('refuses versions and ids that would make an ambiguous scope', () => {
        for (const version of [0, -1, 1.5, Number.NaN, 1_000_000_000])
            expect(() => keyScope('chat', 'c1', version)).toThrow();
        for (const id of ['', 'c#1', 'c|1'])
            expect(() => keyScope('chat', id, 1)).toThrow('not a chat, topic or call id');
    });

    it('treats any other scope as unversioned', () => {
        for (const scope of ['chat:c1', 'draft:c1', 'chat:c1#0', 'chat:c1#01', 'note:c1#1', 'chat:#1', 'chat:c1#1#2']) {
            expect(parseKeyScope(scope)).toBeNull();
        }
    });

    it('signs a key version as its maker, and the signature covers the key, the scope and the roster head', () => {
        const key = generateRoomKey();
        const scope = keyScope('chat', 'c1', 2);
        const st = signRoomKey(key, scope, alice, 'head-7');
        expect(st).toMatchObject({ by: alice.userId, k: alice.publicKeyId, h: 'head-7' });
        expect(verifyRoomKey(st, key, scope, publicIdentity(alice))).toBe(true);

        expect(verifyRoomKey(st, generateRoomKey(), scope, publicIdentity(alice))).toBe(false);
        expect(verifyRoomKey(st, key, keyScope('chat', 'c1', 3), publicIdentity(alice))).toBe(false);
        expect(verifyRoomKey(st, key, keyScope('topic', 'c1', 2), publicIdentity(alice))).toBe(false);
        expect(verifyRoomKey({ ...st, h: 'head-8' }, key, scope, publicIdentity(alice))).toBe(false);
        expect(verifyRoomKey(st, key, scope, publicIdentity(bob))).toBe(false);
        expect(verifyRoomKey({ ...st, by: bob.userId, k: bob.publicKeyId }, key, scope, publicIdentity(bob))).toBe(
            false,
        );
        expect(verifyRoomKey(st, key, 'chat:c1', publicIdentity(alice))).toBe(false);
    });

    it('rejects a statement whose maker key is not self-consistent', () => {
        const key = generateRoomKey();
        const scope = keyScope('chat', 'c1', 1);
        const st = signRoomKey(key, scope, alice);
        expect(st.h).toBe('');
        const forged = { ...publicIdentity(alice), xwingPub: publicIdentity(bob).xwingPub };
        expect(verifyRoomKey(st, key, scope, forged)).toBe(false);
    });

    it('signs versioned scopes only', () => {
        expect(() => signRoomKey(generateRoomKey(), 'chat:c1', alice)).toThrow('versioned scope');
    });

    it('seals and opens a key for one version only', () => {
        const key = generateRoomKey();
        const env = sealKeyTo(key, publicIdentity(bob), keyScope('chat', 'c1', 3));
        expect(openSealedKey(env, bob, keyScope('chat', 'c1', 3))).toBe(key);
        expect(() => openSealedKey(env, bob, keyScope('chat', 'c1', 2))).toThrow();
    });
});

describe('messages', () => {
    const roomKey = () => generateRoomKey();

    it('round-trips a payload and proves its author', () => {
        const key = roomKey();
        const env = encryptMessage({ text: 'hi' }, key, ctx(), alice);
        expect(JSON.parse(env)).toMatchObject({ v: 2, k: alice.publicKeyId });
        expect(messageAuthorKeyId(env)).toBe(alice.publicKeyId);
        const opened = openMessage<{ text: string }>(env, key, ctx());
        expect(opened.payload.text).toBe('hi');
        expect(opened.authorKeyId).toBe(alice.publicKeyId);
        expect(verifyMessageAuthor(opened, ctx(), publicIdentity(alice))).toBe(true);
    });

    it('names its key version, and opens only under that version', () => {
        const key = roomKey();
        const env = encryptMessage({ text: 'v3' }, key, ctx({ scope: 'chat:c1#3' }), alice);
        expect(JSON.parse(env)).toMatchObject({ e: 3 });
        expect(messageKeyVersion(env)).toBe(3);
        expect(openMessage<{ text: string }>(env, key, ctx({ scope: 'chat:c1#3' })).payload.text).toBe('v3');
        expect(() => openMessage(env, key, ctx({ scope: 'chat:c1#2' }))).toThrow('another key version');
        expect(() => openMessage(env, key, ctx({ scope: 'chat:c1' }))).toThrow('another key version');
    });

    it('fails to open when the version in the transport is changed', () => {
        const key = roomKey();
        const env = JSON.parse(encryptMessage({ text: 'x' }, key, ctx({ scope: 'chat:c1#3' }), alice));
        const moved = JSON.stringify({ ...env, e: 2 });
        expect(() => openMessage(moved, key, ctx({ scope: 'chat:c1#2' }))).toThrow();
        for (const e of [0, 1.5, '3'])
            expect(() => messageKeyVersion(JSON.stringify({ ...env, e }))).toThrow('not a v2');
    });

    it('carries no version for a draft scope', () => {
        const key = roomKey();
        const env = encryptMessage({ text: 'draft' }, key, ctx({ scope: 'draft:c1' }), alice);
        expect(messageKeyVersion(env)).toBeNull();
        expect(openMessage<{ text: string }>(env, key, ctx({ scope: 'draft:c1' })).payload.text).toBe('draft');
    });

    it('pads a plain object to a size bucket and leaves other values unpadded', () => {
        const key = roomKey();
        const padded = openMessage<Record<string, unknown>>(encryptMessage({ a: 1 }, key, ctx(), alice), key, ctx());
        expect(JSON.stringify(padded.payload).length).toBeGreaterThan(110);
        expect(JSON.stringify(padded.payload).length).toBeLessThanOrEqual(128);
        expect(openMessage(encryptMessage('text', key, ctx(), alice), key, ctx()).payload).toBe('text');
        const big = { text: 'x'.repeat(20000) };
        const len = JSON.stringify(openMessage(encryptMessage(big, key, ctx(), alice), key, ctx()).payload).length;
        expect(len).toBeGreaterThan(32768 - 10);
        expect(len).toBeLessThanOrEqual(32768);
        const exact = { t: 'x'.repeat(128 - 8) };
        expect(openMessage(encryptMessage(exact, key, ctx(), alice), key, ctx()).payload).toEqual(exact);
    });

    it("won't open in another chat, under another id or author, or with another key", () => {
        const key = roomKey();
        const env = encryptMessage({ text: 'hi' }, key, ctx(), alice);
        expect(() => openMessage(env, key, ctx({ scope: 'chat:c2#1' }))).toThrow();
        expect(() => openMessage(env, key, ctx({ messageId: 'm2' }))).toThrow();
        expect(() => openMessage(env, key, ctx({ authorId: bob.userId }))).toThrow();
        expect(() => openMessage(env, roomKey(), ctx())).toThrow();
    });

    it('catches a member who forges a message under another author with the shared room key', () => {
        const key = roomKey();
        // Bob holds the room key and encrypts "as Alice", but can only sign with his own key.
        const fakeCtx = ctx({ authorId: alice.userId });
        const forged = encryptMessage({ text: 'pay mallory' }, key, ctx({ authorId: bob.userId }), bob);
        const parsed = JSON.parse(forged) as Record<string, string>;
        const relabelled = JSON.stringify({ ...parsed, k: alice.publicKeyId });
        expect(() => openMessage(relabelled, key, fakeCtx)).toThrow();
        const opened = openMessage(forged, key, ctx({ authorId: bob.userId }));
        expect(verifyMessageAuthor(opened, ctx({ authorId: bob.userId }), publicIdentity(alice))).toBe(false);
    });

    it('refuses a wrong author key, a broken binding, a changed signature or an envelope it does not know', () => {
        const key = roomKey();
        const env = encryptMessage({ text: 'hi' }, key, ctx(), alice);
        const opened = openMessage(env, key, ctx());
        expect(verifyMessageAuthor(opened, ctx(), publicIdentity(bob))).toBe(false);
        expect(verifyMessageAuthor(opened, ctx({ authorId: bob.userId }), publicIdentity(alice))).toBe(false);
        const otherKeyOfAlice = generateIdentity(alice.userId);
        expect(verifyMessageAuthor(opened, ctx(), publicIdentity(otherKeyOfAlice))).toBe(false);
        expect(verifyMessageAuthor(opened, ctx(), { ...publicIdentity(alice), keySig: bob.keySig })).toBe(false);
        expect(
            verifyMessageAuthor(
                { ...opened, signature: signEd25519('other', alice.ed25519Priv) },
                ctx(),
                publicIdentity(alice),
            ),
        ).toBe(false);
        expect(() => openMessage(JSON.stringify({ v: 1, n: 'a', c: 'b' }), key, ctx())).toThrow(
            'not a v2 message envelope',
        );
    });

    it('will not sign a message for an author other than the signing identity', () => {
        expect(() => encryptMessage({}, roomKey(), ctx({ authorId: bob.userId }), alice)).toThrow(
            'not the message author',
        );
    });
});

describe('files', () => {
    it('round-trips bytes and checks the blob against the hash its message carries', () => {
        const key = generateRoomKey();
        const bytes = new Uint8Array([1, 2, 3, 4]);
        const { blob, hash } = encryptFile(bytes, key, 'chat:c1#1');
        expect(hash).toBe(blobHash(blob));
        expect(blob).toHaveLength(24 + 4 + 16);
        expect(decryptFile(blob, key, 'chat:c1#1', hash)).toEqual(bytes);
    });

    it('refuses a swapped blob, another scope or another key', () => {
        const key = generateRoomKey();
        const { blob, hash } = encryptFile(new Uint8Array([9]), key, 'chat:c1#1');
        const other = encryptFile(new Uint8Array([8]), key, 'chat:c1#1');
        expect(() => decryptFile(other.blob, key, 'chat:c1#1', hash)).toThrow('does not match');
        expect(() => decryptFile(blob, key, 'chat:c2#1', hash)).toThrow();
        expect(() => decryptFile(blob, generateRoomKey(), 'chat:c1#1', hash)).toThrow();
    });
});

describe('identity backup', () => {
    it('derives the backup key with Argon2id at the moderate cost', () => {
        const spy = vi.spyOn(_sodium, 'crypto_pwhash');
        const blob = backupIdentity('correct horse', alice);
        expect(spy).toHaveBeenCalledWith(
            _sodium.crypto_secretbox_KEYBYTES,
            'correct horse',
            expect.any(Uint8Array),
            _sodium.crypto_pwhash_OPSLIMIT_MODERATE,
            _sodium.crypto_pwhash_MEMLIMIT_MODERATE,
            _sodium.crypto_pwhash_ALG_ARGON2ID13,
        );
        vi.restoreAllMocks();
        expect(JSON.parse(blob)).toMatchObject({ v: 2, alg: 'argon2id' });
    });

    it('restores the same identity, binding included, and refuses a wrong passphrase or a v1 backup', () => {
        atMinimumCost();
        const blob = backupIdentity('pass', alice);
        expect(restoreIdentity('pass', blob)).toEqual(alice);
        expect(() => restoreIdentity('wrong', blob)).toThrow();
        expect(() => restoreIdentity('pass', JSON.stringify({ ...JSON.parse(blob), v: 1 }))).toThrow(
            'not a v2 identity backup',
        );
        vi.restoreAllMocks();
    });
});

describe('safety numbers', () => {
    it('are the same from both sides, 30 digits in groups of five', () => {
        const n = safetyNumber(publicIdentity(alice), publicIdentity(bob));
        expect(n).toBe(safetyNumber(publicIdentity(bob), publicIdentity(alice)));
        expect(n).toMatch(/^(\d{5} ){5}\d{5}$/);
    });

    it('change when either key of either person changes, the key-receiving one included', () => {
        const n = safetyNumber(publicIdentity(alice), publicIdentity(bob));
        const swappedKem = { ...publicIdentity(bob), xwingPub: alice.xwingPub };
        expect(safetyNumber(publicIdentity(alice), swappedKem)).not.toBe(n);
        const swappedSigner = { ...publicIdentity(bob), ed25519Pub: alice.ed25519Pub };
        expect(safetyNumber(publicIdentity(alice), swappedSigner)).not.toBe(n);
        expect(safetyNumber(publicIdentity(alice), publicIdentity(generateIdentity('bob-id')))).not.toBe(n);
    });
});

describe('identity hand-over to a new device', () => {
    const LINK = '0192f5a8-0000-7000-8000-00000000001d';
    const expected = () => ({ linkId: LINK, userId: alice.userId, publicKeyId: alice.publicKeyId });

    it('gives the new device exactly the identity the existing one holds', () => {
        const keys = generateIdentityLinkKeys();
        const envelope = sealIdentityForLink(alice, LINK, keys.publicKey);
        expect(fromB64(envelope)[0]).toBe(1);
        expect(openLinkedIdentity(envelope, keys, expected())).toEqual(alice);
    });

    it('opens for the device it was sealed to only, under its own link and account', () => {
        const keys = generateIdentityLinkKeys();
        const envelope = sealIdentityForLink(alice, LINK, keys.publicKey);
        expect(() => openLinkedIdentity(envelope, generateIdentityLinkKeys(), expected())).toThrow();
        expect(() => openLinkedIdentity(envelope, keys, { ...expected(), linkId: 'another-link' })).toThrow();
        expect(() => openLinkedIdentity(envelope, keys, { ...expected(), userId: bob.userId })).toThrow();
        const bytes = fromB64(envelope);
        bytes[bytes.length - 1]! ^= 1;
        expect(() => openLinkedIdentity(b64(bytes), keys, expected())).toThrow();
        const otherKind = fromB64(envelope);
        otherKind[0] = 2;
        expect(() => openLinkedIdentity(b64(otherKind), keys, expected())).toThrow('not an identity link envelope');
    });

    it('refuses an identity the account does not publish, however well it is sealed', () => {
        const keys = generateIdentityLinkKeys();
        const impostor = generateIdentity(alice.userId);
        const envelope = sealIdentityForLink(impostor, LINK, keys.publicKey);
        expect(() => openLinkedIdentity(envelope, keys, expected())).toThrow('not the identity this account publishes');
    });

    it('refuses another account inside an envelope bound to this one', () => {
        const keys = generateIdentityLinkKeys();
        const renamed = { ...bob, userId: alice.userId };
        const envelope = sealIdentityForLink(renamed, LINK, keys.publicKey);
        expect(() => openLinkedIdentity(envelope, keys, expected())).toThrow('not the identity this account publishes');
    });

    it('refuses to seal to something that is not an X-Wing key or under a malformed link id', () => {
        expect(() => sealIdentityForLink(alice, LINK, b64(new Uint8Array(32)))).toThrow('not an X-Wing public key');
        const keys = generateIdentityLinkKeys();
        expect(() => sealIdentityForLink(alice, 'a|b', keys.publicKey)).toThrow('not a device link id');
    });

    it('names a public key by 16 unambiguous characters, typed any way a person types them', () => {
        const keys = generateIdentityLinkKeys();
        const code = identityLinkCode(keys.publicKey);
        expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{16}$/);
        const typed = `${code.slice(0, 4)}-${code.slice(4, 8)} ${code.slice(8)}`.toLowerCase();
        expect(matchesIdentityLinkCode(typed, keys.publicKey)).toBe(true);
        expect(matchesIdentityLinkCode(code.replace(/0/g, 'O').replace(/1/g, 'l'), keys.publicKey)).toBe(true);
        expect(matchesIdentityLinkCode(code, generateIdentityLinkKeys().publicKey)).toBe(false);
        expect(matchesIdentityLinkCode(code.slice(0, 15), keys.publicKey)).toBe(false);
    });

    it('carries the link and a hash of its key in a short QR text, and reads nothing else from one', () => {
        const keys = generateIdentityLinkKeys();
        const text = identityLinkQrText(LINK, keys.publicKey);
        expect(text.length).toBeLessThan(140);
        const scanned = parseIdentityLinkQr(text)!;
        expect(scanned.linkId).toBe(LINK);
        expect(matchesIdentityLinkQr(scanned, keys.publicKey)).toBe(true);
        expect(matchesIdentityLinkQr(scanned, generateIdentityLinkKeys().publicKey)).toBe(false);
        expect(matchesIdentityLinkQr(scanned, b64(new Uint8Array(32)))).toBe(false);
        expect(matchesIdentityLinkQr({ keyHash: 'zz' }, keys.publicKey)).toBe(false);
        const hash = scanned.keyHash;
        for (const other of [
            'https://example.com',
            `${text}|extra`,
            `hushgard-link-v1||${hash}`,
            `hushgard-link-v1|bad link|${hash}`,
            `hushgard-link-v1|${LINK}|`,
            `hushgard-link-v1|${LINK}|${hash.toUpperCase()}`,
            `hushgard-link-v1|${LINK}|${hash.slice(1)}`,
            text.replace('hushgard-link-v1', 'hushgard-link-v2'),
        ]) {
            expect(parseIdentityLinkQr(other)).toBeNull();
        }
    });

    it('refuses to make a QR text for a bad link id or a key that is not X-Wing', () => {
        const keys = generateIdentityLinkKeys();
        expect(() => identityLinkQrText('bad link', keys.publicKey)).toThrow('not a device link id');
        expect(() => identityLinkQrText(LINK, b64(new Uint8Array(32)))).toThrow('not an X-Wing public key');
    });
});

describe('device endorsement', () => {
    const point = (fill: number) => b64(Uint8Array.from([4, ...new Array<number>(64).fill(fill)]));
    const device = (over: Partial<MlsDevice> = {}): MlsDevice => ({
        userId: alice.userId,
        orgId: 'org-1',
        deviceId: 'device-1',
        sigPub: point(7),
        ...over,
    });

    it('signs the user, organization, device, the hash of its key and the time', () => {
        const issuedAt = '2026-12-23T10:00:00.000Z';
        const hash = _sodium.to_hex(_sodium.crypto_hash_sha256(fromB64(point(7))));
        expect(deviceEndorsementText(device(), issuedAt)).toBe(
            `hushgard-mls-device-v1|alice-id|org-1|device-1|${hash}|${issuedAt}`,
        );
        const endorsement = signDeviceEndorsement(device(), alice, issuedAt);
        expect(endorsement).toMatchObject({ publicKeyId: alice.publicKeyId, issuedAt });
        expect(verifyDeviceEndorsement(endorsement, device(), publicIdentity(alice))).toBe(true);
    });

    it('stamps the current time when none is given', () => {
        const before = Date.now();
        const { issuedAt } = signDeviceEndorsement(device(), alice);
        expect(Date.parse(issuedAt)).toBeGreaterThanOrEqual(before);
        expect(Date.parse(issuedAt)).toBeLessThanOrEqual(Date.now());
    });

    it('holds for that user, organization, device, key and time only', () => {
        const endorsement = signDeviceEndorsement(device(), alice);
        const identity = publicIdentity(alice);
        for (const other of [
            device({ orgId: 'org-2' }),
            device({ deviceId: 'device-2' }),
            device({ sigPub: point(8) }),
            device({ userId: bob.userId }),
        ]) {
            expect(verifyDeviceEndorsement(endorsement, other, identity)).toBe(false);
        }
        const redated = { ...endorsement, issuedAt: '2020-01-01T00:00:00.000Z' };
        expect(verifyDeviceEndorsement(redated, device(), identity)).toBe(false);
    });

    it('is refused when another key signed it, whatever it claims', () => {
        const identity = publicIdentity(alice);
        const impostor = generateIdentity(alice.userId);
        const forged = signDeviceEndorsement(device(), impostor);
        expect(verifyDeviceEndorsement(forged, device(), identity)).toBe(false);
        expect(verifyDeviceEndorsement({ ...forged, publicKeyId: alice.publicKeyId }, device(), identity)).toBe(false);
        const bad = { ...signDeviceEndorsement(device(), alice), signature: 'AAAA' };
        expect(verifyDeviceEndorsement(bad, device(), identity)).toBe(false);
    });

    it('is refused for an identity whose binding does not verify', () => {
        const endorsement = signDeviceEndorsement(device(), alice);
        const swapped = { ...publicIdentity(alice), keySig: bob.keySig };
        expect(verifyDeviceEndorsement(endorsement, device(), swapped)).toBe(false);
    });

    it('endorses only the own devices of the identity', () => {
        expect(() => signDeviceEndorsement(device({ userId: bob.userId }), alice)).toThrow('its own devices');
    });

    it('refuses a key that is no uncompressed P-256 point and fields that could shift the text', () => {
        const compressed = b64(Uint8Array.from([2, ...new Array<number>(32).fill(7)]));
        const wrongPrefix = b64(Uint8Array.from([3, ...new Array<number>(64).fill(7)]));
        for (const sigPub of [compressed, wrongPrefix]) {
            expect(() => signDeviceEndorsement(device({ sigPub }), alice)).toThrow('uncompressed P-256');
        }
        for (const over of [{ orgId: '' }, { orgId: 'org|1' }, { deviceId: 'a|b' }]) {
            expect(() => signDeviceEndorsement(device(over), alice)).toThrow('endorsement field');
        }
        const endorsement = signDeviceEndorsement(device(), alice);
        const broken = device({ sigPub: 'not base64!' });
        expect(verifyDeviceEndorsement(endorsement, broken, publicIdentity(alice))).toBe(false);
    });
});
