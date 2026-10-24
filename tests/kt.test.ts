import { beforeAll, describe, expect, it } from 'vitest';
import _sodium from 'libsodium-wrappers-sumo';
import { checkKtHistory, KT_LABEL, ktBinding, verifyKtBinding, type KtPublicKey, type SignedKey } from '../src/kt.js';

/**
 * Key-transparency verification (PROTOCOL.md §10) against a real Ed25519 directory keypair made
 * here: the binding text, the fail-closed rules for one key, and the append-only history check.
 */

let sodium: typeof _sodium;
let dirPub: string;
let dirPriv: Uint8Array;

const b64 = (u: Uint8Array): string => sodium.to_base64(u, sodium.base64_variants.ORIGINAL);

function sign(k: SignedKey, priv: Uint8Array = dirPriv): string {
    return b64(sodium.crypto_sign_detached(sodium.from_string(ktBinding(k)), priv));
}

function signed(over: Partial<SignedKey> = {}): SignedKey {
    const k: SignedKey = {
        userId: 'u1',
        seq: 1,
        publicKeyId: 'pk1',
        x25519Pub: 'x25519',
        ed25519Pub: 'ed25519',
        issuedAt: '2026-10-01T00:00:00Z',
        ...over,
    };
    return { ...k, signature: over.signature ?? sign(k) };
}

const configured = (): KtPublicKey => ({ publicKey: dirPub, configured: true });
const off: KtPublicKey = { publicKey: null, configured: false };
const unknown: KtPublicKey = { publicKey: null, configured: false, unknown: true };

beforeAll(async () => {
    await _sodium.ready;
    sodium = _sodium;
    const kp = sodium.crypto_sign_keypair();
    dirPriv = kp.privateKey;
    dirPub = b64(kp.publicKey);
});

describe('ktBinding', () => {
    it('is the versioned, pipe-separated text the directory signs', () => {
        expect(KT_LABEL).toBe('hushgard-kt-v1');
        expect(
            ktBinding({
                userId: 'u1',
                seq: 3,
                publicKeyId: 'pk',
                x25519Pub: 'X',
                ed25519Pub: 'E',
                issuedAt: '2026-10-01T00:00:00Z',
            }),
        ).toBe('hushgard-kt-v1|u1|3|pk|X|E|2026-10-01T00:00:00Z');
    });

    it('leaves absent seq and issuedAt empty', () => {
        expect(ktBinding({ userId: 'u1', publicKeyId: 'pk', x25519Pub: 'X', ed25519Pub: 'E', issuedAt: null })).toBe(
            'hushgard-kt-v1|u1||pk|X|E|',
        );
    });
});

describe('verifyKtBinding', () => {
    it('accepts a correctly signed binding', async () => {
        expect(await verifyKtBinding(signed(), configured())).toBe(true);
    });

    it.each([
        ['userId', { userId: 'attacker' }],
        ['publicKeyId', { publicKeyId: 'pk-evil' }],
        ['x25519Pub', { x25519Pub: 'evil-x' }],
        ['ed25519Pub', { ed25519Pub: 'evil-ed' }],
        ['seq', { seq: 9 }],
        ['issuedAt', { issuedAt: '2030-01-01T00:00:00Z' }],
    ])('rejects a binding whose %s was tampered after signing', async (_f, tamper) => {
        expect(await verifyKtBinding({ ...signed(), ...tamper }, configured())).toBe(false);
    });

    it('rejects a signature made by another key and a malformed one (without throwing)', async () => {
        const other = sodium.crypto_sign_keypair();
        const k = signed();
        expect(await verifyKtBinding({ ...k, signature: sign(k, other.privateKey) }, configured())).toBe(false);
        expect(await verifyKtBinding({ ...k, signature: 'not base64 !!' }, configured())).toBe(false);
    });

    it('rejects an unsigned or incomplete key while KT is configured', async () => {
        const k = signed();
        expect(await verifyKtBinding({ ...k, signature: null }, configured())).toBe(false);
        expect(await verifyKtBinding({ ...k, seq: undefined }, configured())).toBe(false);
        expect(await verifyKtBinding({ ...k, issuedAt: null }, configured())).toBe(false);
        expect(await verifyKtBinding(k, { publicKey: null, configured: true })).toBe(false);
    });

    it('fails closed when the KT status is unknown', async () => {
        expect(await verifyKtBinding(signed(), unknown)).toBe(false);
    });

    it('accepts any key on a node that explicitly has KT off', async () => {
        expect(await verifyKtBinding({ ...signed(), signature: 'garbage' }, off)).toBe(true);
        expect(await verifyKtBinding({ userId: 'u', publicKeyId: 'a', x25519Pub: 'x', ed25519Pub: 'e' }, off)).toBe(
            true,
        );
    });
});

describe('checkKtHistory', () => {
    const chain = (n: number): SignedKey[] =>
        Array.from({ length: n }, (_v, i) => signed({ userId: 'me', seq: i + 1, publicKeyId: `pk${i + 1}` }));
    const withoutUser = (keys: SignedKey[]) => keys.map(({ userId: _u, ...rest }) => rest);

    it('is clean for a valid append-only chain whose head is this device (entries may omit userId)', async () => {
        expect(await checkKtHistory(withoutUser(chain(3)), 'me', 'pk3', configured())).toEqual([]);
    });

    it('has nothing to check in an empty history', async () => {
        expect(await checkKtHistory([], 'me', 'x', configured())).toEqual([]);
    });

    it('flags a seq gap, a bad signature and a substituted current key', async () => {
        const h = chain(3);
        expect(await checkKtHistory([h[0]!, h[2]!], 'me', 'pk3', configured())).toEqual(['seq gap at 3']);
        expect(await checkKtHistory([h[0]!, { ...h[1]!, x25519Pub: 'evil' }], 'me', 'pk2', configured())).toEqual([
            'bad signature at seq 2',
        ]);
        expect(await checkKtHistory(h, 'me', 'pk-mine', configured())).toEqual([
            'current published key does not match this device — possible key substitution',
        ]);
    });

    it('binds the caller user id, so another user’s chain does not verify', async () => {
        expect(await checkKtHistory(withoutUser(chain(1)), 'someone-else', 'pk1', configured())).toEqual([
            'bad signature at seq 1',
        ]);
    });

    it('flags unsigned entries while KT is configured', async () => {
        const h = chain(2);
        expect(await checkKtHistory([h[0]!, { ...h[1]!, signature: null }], 'me', 'pk2', configured())).toEqual([
            'unsigned entry at seq 2',
        ]);
    });

    it('skips signatures when KT is off but still checks continuity and the head key', async () => {
        const hist = [{ ...signed({ userId: 'me', seq: 1, publicKeyId: 'a' }), signature: 'whatever' }];
        expect(await checkKtHistory(hist, 'me', 'a', off)).toEqual([]);
        expect(await checkKtHistory(hist, 'me', 'b', off)).toHaveLength(1);
    });

    it('reports unverified history when the KT key is unavailable', async () => {
        expect(await checkKtHistory(chain(1), 'me', 'pk1', unknown)).toEqual([
            'kt key unavailable — history signatures not verified',
        ]);
    });

    it('treats a missing seq as a gap', async () => {
        expect(await checkKtHistory([{ publicKeyId: 'a', x25519Pub: 'x', ed25519Pub: 'e' }], 'me', 'a', off)).toEqual([
            'seq gap at undefined',
        ]);
    });
});
