import { beforeAll, describe, expect, it } from 'vitest';
import _sodium from 'libsodium-wrappers-sumo';
import { generateIdentity, initCrypto, publicIdentity, type Identity } from './index.js';
import { checkKtHistory, KT_LABEL, ktBinding, verifyKtBinding, type KtPublicKey, type SignedKey } from './kt.js';

/**
 * Key-transparency verification (PROTOCOL.md §10) against a real Ed25519 directory key pair made
 * here and real identities: the binding text, the fail-closed rules for one key (the key's own
 * binding always counts), and the append-only history check.
 */

let sodium: typeof _sodium;
let dirPub: string;
let dirPriv: Uint8Array;
const identities = new Map<string, Identity>();

const b64 = (u: Uint8Array): string => sodium.to_base64(u, sodium.base64_variants.ORIGINAL);

function sign(k: SignedKey, priv: Uint8Array = dirPriv): string {
    return b64(sodium.crypto_sign_detached(sodium.from_string(ktBinding(k)), priv));
}

/** A real identity for `userId` (one per label, so a history has distinct keys). */
function identity(userId: string, label = 'k1'): Identity {
    const key = `${userId}/${label}`;
    if (!identities.has(key)) identities.set(key, generateIdentity(userId));
    return identities.get(key)!;
}

function signed(over: Partial<SignedKey> = {}, label = 'k1'): SignedKey {
    const id = publicIdentity(identity(over.userId ?? 'u1', label));
    const k: SignedKey = { ...id, seq: 1, issuedAt: '2026-10-01T00:00:00Z', ...over };
    return { ...k, signature: over.signature ?? sign(k) };
}

const configured = (): KtPublicKey => ({ publicKey: dirPub, configured: true });
const off: KtPublicKey = { publicKey: null, configured: false };
const unknown: KtPublicKey = { publicKey: null, configured: false, unknown: true };

beforeAll(async () => {
    await initCrypto();
    sodium = _sodium;
    const kp = sodium.crypto_sign_keypair();
    dirPriv = kp.privateKey;
    dirPub = b64(kp.publicKey);
});

describe('ktBinding', () => {
    it('is the versioned, pipe-separated text the directory signs', () => {
        expect(KT_LABEL).toBe('hushgard-kt-v2');
        expect(
            ktBinding({
                userId: 'u1',
                seq: 3,
                publicKeyId: 'pk',
                xwingPub: 'X',
                ed25519Pub: 'E',
                keySig: 'S',
                issuedAt: '2026-10-01T00:00:00Z',
            }),
        ).toBe('hushgard-kt-v2|u1|3|pk|X|E|S|2026-10-01T00:00:00Z');
    });

    it('leaves absent seq and issuedAt empty', () => {
        expect(
            ktBinding({ userId: 'u1', publicKeyId: 'pk', xwingPub: 'X', ed25519Pub: 'E', keySig: 'S', issuedAt: null }),
        ).toBe('hushgard-kt-v2|u1||pk|X|E|S|');
    });
});

describe('verifyKtBinding', () => {
    it('accepts a correctly signed, self-consistent key', async () => {
        expect(await verifyKtBinding(signed(), configured())).toBe(true);
    });

    it.each([
        ['seq', { seq: 9 }],
        ['issuedAt', { issuedAt: '2030-01-01T00:00:00Z' }],
    ])('rejects a key whose %s was tampered after signing', async (_f, tamper) => {
        expect(await verifyKtBinding({ ...signed(), ...tamper }, configured())).toBe(false);
    });

    it('rejects a directory-signed key whose own binding is broken (a swapped X-Wing key)', async () => {
        const k = signed();
        const swapped: SignedKey = { ...k, xwingPub: identity('mallory').xwingPub };
        expect(await verifyKtBinding({ ...swapped, signature: sign(swapped) }, configured())).toBe(false);
        expect(await verifyKtBinding({ ...swapped, signature: null }, off)).toBe(false);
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

    it('accepts any self-consistent key on a node that explicitly has KT off', async () => {
        expect(await verifyKtBinding({ ...signed(), signature: 'garbage' }, off)).toBe(true);
        expect(await verifyKtBinding(publicIdentity(identity('u2')), off)).toBe(true);
    });
});

describe('checkKtHistory', () => {
    const chain = (n: number): SignedKey[] =>
        Array.from({ length: n }, (_v, i) => signed({ userId: 'me', seq: i + 1 }, `k${i + 1}`));
    const withoutUser = (keys: SignedKey[]) => keys.map(({ userId: _u, ...rest }) => rest);
    const head = (keys: SignedKey[]) => keys[keys.length - 1]!.publicKeyId;

    it('is clean for a valid append-only chain whose head is this device (entries may omit userId)', async () => {
        const h = chain(3);
        expect(await checkKtHistory(withoutUser(h), 'me', head(h), configured())).toEqual([]);
    });

    it('has nothing to check in an empty history', async () => {
        expect(await checkKtHistory([], 'me', 'x', configured())).toEqual([]);
    });

    it('flags a seq gap, a bad signature, a broken key binding and a substituted current key', async () => {
        const h = chain(3);
        expect(await checkKtHistory([h[0]!, h[2]!], 'me', head(h), configured())).toEqual(['seq gap at 3']);
        expect(
            await checkKtHistory(
                [h[0]!, { ...h[1]!, issuedAt: '2031-01-01T00:00:00Z' }],
                'me',
                h[1]!.publicKeyId,
                configured(),
            ),
        ).toEqual(['bad signature at seq 2']);
        const broken = { ...h[1]!, xwingPub: identity('mallory').xwingPub };
        expect(
            await checkKtHistory(
                [h[0]!, { ...broken, signature: sign(broken) }],
                'me',
                h[1]!.publicKeyId,
                configured(),
            ),
        ).toEqual(['broken key binding at seq 2']);
        expect(await checkKtHistory(h, 'me', 'pk-mine', configured())).toEqual([
            'current published key does not match this device: possible key substitution',
        ]);
    });

    it("binds the caller user id, so another user's chain does not verify", async () => {
        const h = chain(1);
        expect(await checkKtHistory(withoutUser(h), 'someone-else', head(h), configured())).toEqual([
            'broken key binding at seq 1',
            'bad signature at seq 1',
        ]);
    });

    it('flags unsigned entries while KT is configured', async () => {
        const h = chain(2);
        expect(await checkKtHistory([h[0]!, { ...h[1]!, signature: null }], 'me', head(h), configured())).toEqual([
            'unsigned entry at seq 2',
        ]);
    });

    it('skips directory signatures when KT is off but still checks continuity, bindings and the head key', async () => {
        const hist = [{ ...signed({ userId: 'me', seq: 1 }, 'off'), signature: 'whatever' }];
        expect(await checkKtHistory(hist, 'me', head(hist), off)).toEqual([]);
        expect(await checkKtHistory(hist, 'me', 'b', off)).toHaveLength(1);
    });

    it('reports unverified history when the KT key is unavailable', async () => {
        const h = chain(1);
        expect(await checkKtHistory(h, 'me', head(h), unknown)).toEqual([
            'kt key unavailable: history signatures not verified',
        ]);
    });

    it('treats a missing seq as a gap', async () => {
        const k = publicIdentity(identity('me', 'noseq'));
        expect(await checkKtHistory([k], 'me', k.publicKeyId, off)).toEqual(['seq gap at undefined']);
    });
});
