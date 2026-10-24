import { describe, it, expect, beforeAll, vi } from 'vitest';
import {
    initCrypto,
    generateIdentity,
    generateRoomKey,
    sealRoomKeyTo,
    unsealRoomKey,
    encryptMessage,
    decryptMessage,
    backupIdentity,
    restoreIdentity,
    safetyNumber,
    publicKeyIdFor,
    verifyEd25519,
    deriveCallKey,
    encryptBytes,
    decryptBytes,
    LIBRARY,
} from '../src/index.js';
import _sodium from 'libsodium-wrappers-sumo';
import pkg from '../package.json' with { type: 'json' };

beforeAll(async () => {
    await initCrypto();
});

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

describe('LIBRARY', () => {
    it('names this package, its exact version and its public source', () => {
        expect(LIBRARY).toEqual({
            name: pkg.name,
            version: pkg.version,
            repository: pkg.repository.url.replace(/^git\+/, '').replace(/\.git$/, ''),
        });
    });
});

describe('before initCrypto', () => {
    it('refuses to run any primitive until the library is initialized', async () => {
        vi.resetModules();
        const fresh = await import('../src/index.js');
        expect(() => fresh.generateRoomKey()).toThrow('hushgard-crypto not initialized');
        expect(() => fresh.safetyNumber('a', 'b')).toThrow('hushgard-crypto not initialized');
        await fresh.initCrypto();
        await fresh.initCrypto(); // idempotent
        expect(fresh.generateRoomKey()).toMatch(/=$/);
    });
});

describe('verifyEd25519', () => {
    it('accepts a genuine detached signature and rejects tampering or the wrong key', () => {
        const id = generateIdentity();
        const message = 'user-1|pubkey-id';
        const sig = _sodium.crypto_sign_detached(
            message,
            _sodium.from_base64(id.ed25519Priv, _sodium.base64_variants.ORIGINAL),
        );
        expect(verifyEd25519(b64(sig), message, id.ed25519Pub)).toBe(true);
        expect(verifyEd25519(b64(sig), 'user-1|other', id.ed25519Pub)).toBe(false);
        expect(verifyEd25519(b64(sig), message, generateIdentity().ed25519Pub)).toBe(false);
    });

    it('returns false (never throws) on malformed input', () => {
        const id = generateIdentity();
        expect(verifyEd25519('***not base64***', 'm', id.ed25519Pub)).toBe(false);
        expect(verifyEd25519('AAAA', 'm', id.ed25519Pub)).toBe(false);
        expect(verifyEd25519('AAAA', 'm', 'AAAA')).toBe(false);
    });
});

describe('deriveCallKey', () => {
    it('is deterministic per room key, 32 bytes, and distinct from the room key itself', () => {
        const room = generateRoomKey();
        const call = deriveCallKey(room);
        expect(deriveCallKey(room)).toBe(call);
        expect(call).not.toBe(room);
        expect(_sodium.from_base64(call, _sodium.base64_variants.ORIGINAL)).toHaveLength(32);
        expect(deriveCallKey(generateRoomKey())).not.toBe(call);
    });
});

describe('attachment bytes', () => {
    it('round-trips a file under the room key, with the nonce prepended', () => {
        const room = generateRoomKey();
        const file = new Uint8Array([0, 1, 2, 250, 251, 252]);
        const blob = encryptBytes(file, room);
        expect(blob.length).toBe(24 + file.length + 16);
        expect(Array.from(decryptBytes(blob, room))).toEqual(Array.from(file));
        expect(encryptBytes(file, room)).not.toEqual(blob); // fresh nonce each time
    });

    it('rejects the wrong key and a tampered blob', () => {
        const room = generateRoomKey();
        const blob = encryptBytes(new Uint8Array([9, 9, 9]), room);
        expect(() => decryptBytes(blob, generateRoomKey())).toThrow();
        blob[blob.length - 1]! ^= 0xff;
        expect(() => decryptBytes(blob, room)).toThrow();
    });
});

describe('message padding', () => {
    it('hides the length: different short messages produce same-size ciphertext', () => {
        const room = generateRoomKey();
        const a = encryptMessage({ text: 'hi' }, room);
        const b = encryptMessage({ text: 'a somewhat longer message than the first one' }, room);
        expect(a.length).toBe(b.length);
        expect(decryptMessage<{ text: string; _p?: string }>(a, room).text).toBe('hi');
    });

    it('skips padding when a payload already sits at a bucket edge', () => {
        const room = generateRoomKey();
        const payload = { t: 'x'.repeat(117) }; // serialized length 125, within 9 of the 128 bucket
        expect(decryptMessage<Record<string, unknown>>(encryptMessage(payload, room), room)).toEqual(payload);
    });

    it('pads past the largest bucket in whole 16 KiB steps', () => {
        const room = generateRoomKey();
        const out = decryptMessage<{ t: string; _p: string }>(encryptMessage({ t: 'x'.repeat(20000) }, room), room);
        const size = JSON.stringify(out).length;
        expect(size).toBeGreaterThan(32768 - 16);
        expect(size).toBeLessThanOrEqual(32768); // padded up to the next 16384 multiple
        expect(out.t).toHaveLength(20000);
    });

    it('leaves non-object payloads (strings, arrays, null) untouched', () => {
        const room = generateRoomKey();
        for (const payload of ['plain', [1, 2, 3], null, 7]) {
            expect(decryptMessage(encryptMessage(payload, room), room)).toEqual(payload);
        }
    });
});

describe('restoreIdentity input handling', () => {
    it('rejects a backup that is not JSON', () => {
        expect(() => restoreIdentity('p', 'not json')).toThrow();
    });

    it('rejects a backup whose ciphertext was tampered with', () => {
        atMinimumCost();
        const blob = JSON.parse(backupIdentity('passphrase', generateIdentity())) as { ct: string };
        const ct = _sodium.from_base64(blob.ct, _sodium.base64_variants.ORIGINAL);
        ct[0]! ^= 0xff;
        blob.ct = b64(ct);
        expect(() => restoreIdentity('passphrase', JSON.stringify(blob))).toThrow();
    });
});

describe('Hushgard Crypto v1', () => {
    it('two members derive the same room key via seal/unseal', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const roomKey = generateRoomKey();

        const forBob = sealRoomKeyTo(roomKey, bob.x25519Pub);
        const bobRoomKey = unsealRoomKey(forBob, bob);
        expect(bobRoomKey).toBe(roomKey);

        const forAlice = sealRoomKeyTo(roomKey, alice.x25519Pub);
        expect(unsealRoomKey(forAlice, alice)).toBe(roomKey);
    });

    it('encrypts and decrypts a message under the room key (new member reads history)', () => {
        const roomKey = generateRoomKey();
        const ct = encryptMessage({ text: 'secret plan' }, roomKey);
        // Ciphertext must not leak plaintext.
        expect(ct).not.toContain('secret plan');
        const back = decryptMessage<{ text: string }>(ct, roomKey);
        expect(back.text).toBe('secret plan');

        // A member added later, handed the same room key, can read old messages.
        const laterMember = generateIdentity();
        const sealed = sealRoomKeyTo(roomKey, laterMember.x25519Pub);
        const theirRoomKey = unsealRoomKey(sealed, laterMember);
        expect(decryptMessage<{ text: string }>(ct, theirRoomKey).text).toBe('secret plan');
    });

    it('wrong key cannot decrypt', () => {
        const ct = encryptMessage({ text: 'hi' }, generateRoomKey());
        expect(() => decryptMessage(ct, generateRoomKey())).toThrow();
    });

    it('backup/restore round-trips the identity under a passphrase', () => {
        atMinimumCost();
        const id = generateIdentity();
        const blob = backupIdentity('correct horse battery staple', id);
        const restored = restoreIdentity('correct horse battery staple', blob);
        expect(restored.x25519Priv).toBe(id.x25519Priv);
        expect(restored.ed25519Priv).toBe(id.ed25519Priv);
        expect(restored.publicKeyId).toBe(id.publicKeyId);
        // A restored device unseals a key sealed to the original identity (D5 req3).
        const roomKey = generateRoomKey();
        const sealed = sealRoomKeyTo(roomKey, id.x25519Pub);
        expect(unsealRoomKey(sealed, restored)).toBe(roomKey);
    });

    it('wrong passphrase fails to restore', () => {
        atMinimumCost();
        const blob = backupIdentity('right', generateIdentity());
        expect(() => restoreIdentity('wrong', blob)).toThrow();
    });

    // The one test that runs Argon2id at its real cost — about 1 s alone, two to three times that on a busy
    // machine — so it gets more than the default 5 s; every other backup test runs at the minimum cost.
    it('derives the backup key with Argon2id at the moderate cost, both ways', () => {
        // The blob does not record its cost, so a restore must use the very cost the backup was made with.
        const pwhash = vi.spyOn(_sodium, 'crypto_pwhash');
        const id = generateIdentity();
        const restored = restoreIdentity('passphrase', backupIdentity('passphrase', id));
        expect(restored.x25519Priv).toBe(id.x25519Priv);
        expect(restored.ed25519Priv).toBe(id.ed25519Priv);
        expect(pwhash).toHaveBeenCalledTimes(2);
        for (const call of pwhash.mock.calls) {
            expect(call.slice(3, 6)).toEqual([
                _sodium.crypto_pwhash_OPSLIMIT_MODERATE,
                _sodium.crypto_pwhash_MEMLIMIT_MODERATE,
                _sodium.crypto_pwhash_ALG_ARGON2ID13,
            ]);
        }
    }, 15_000);

    it('safety number is symmetric and stable', () => {
        const a = generateIdentity();
        const b = generateIdentity();
        const ab = safetyNumber(a.ed25519Pub, b.ed25519Pub);
        const ba = safetyNumber(b.ed25519Pub, a.ed25519Pub);
        expect(ab).toBe(ba);
        expect(ab.replace(/\s/g, '')).toMatch(/^\d{30}$/);
    });

    it('publicKeyId is deterministic (64 hex chars)', () => {
        const id = generateIdentity();
        expect(publicKeyIdFor(id.x25519Pub)).toBe(id.publicKeyId);
        expect(id.publicKeyId).toMatch(/^[0-9a-f]{64}$/);
    });
});
