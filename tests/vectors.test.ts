import { beforeAll, describe, expect, it } from 'vitest';
import {
    decryptBytes,
    decryptMessage,
    deriveCallKey,
    initCrypto,
    publicKeyIdFor,
    restoreIdentity,
    safetyNumber,
    unsealRoomKey,
} from '../src/index.js';
import { ktBinding, verifyKtBinding } from '../src/kt.js';
import v from '../test-vectors/v1.json' with { type: 'json' };

/**
 * The published test vectors (PROTOCOL.md §12): fixed inputs and the outputs this implementation must
 * reproduce. An independent implementation that passes the same vectors speaks the same protocol.
 */

const fromB64 = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'base64'));

beforeAll(async () => {
    await initCrypto();
});

describe('test vectors v1', () => {
    it('§2 publicKeyId = hex(BLAKE2b-32(X25519 public key))', () => {
        expect(publicKeyIdFor(v.publicKeyId.x25519Pub)).toBe(v.publicKeyId.publicKeyId);
        expect(v.publicKeyId.publicKeyId).toMatch(/^[0-9a-f]{64}$/);
    });

    it('§3 a sealed room key opens with the recipient key pair', () => {
        expect(unsealRoomKey(v.sealedRoomKey.sealed, v.identities.alice)).toBe(v.sealedRoomKey.roomKey);
    });

    it('§4 the message envelope decrypts to the padded payload', () => {
        const envelope = JSON.parse(v.message.envelope) as { v: number; n: string; c: string };
        expect(envelope.v).toBe(1);
        expect(fromB64(envelope.n)).toHaveLength(24);
        expect(decryptMessage(v.message.envelope, v.message.roomKey)).toEqual(v.message.payload);
        // The padded plaintext JSON fills its bucket (here the first one, 128 bytes) up to a byte.
        expect(JSON.stringify(v.message.payload).length).toBeGreaterThan(120);
        expect(JSON.stringify(v.message.payload).length).toBeLessThanOrEqual(128);
    });

    it('§5 the attachment blob is nonce || AEAD ciphertext', () => {
        const plain = decryptBytes(fromB64(v.attachment.blob), v.attachment.roomKey);
        expect(Buffer.from(plain).toString('base64')).toBe(v.attachment.plaintext);
    });

    it('§6 the call key is BLAKE2b-32(label || room key)', () => {
        expect(v.callKey.label).toBe('hushgard-call-e2ee-v1');
        expect(deriveCallKey(v.callKey.roomKey)).toBe(v.callKey.callKey);
    });

    it('§7 the identity backup restores the same identity (Argon2id at the real cost)', () => {
        const restored = restoreIdentity(v.backup.passphrase, v.backup.backup);
        expect(restored).toMatchObject(v.backup.restores);
        expect(JSON.parse(v.backup.backup)).toMatchObject({ v: 1, alg: 'argon2id' });
    });

    it('§9 the safety number is the same from both sides', () => {
        expect(safetyNumber(v.safetyNumber.a, v.safetyNumber.b)).toBe(v.safetyNumber.safetyNumber);
        expect(safetyNumber(v.safetyNumber.b, v.safetyNumber.a)).toBe(v.safetyNumber.safetyNumber);
        expect(v.safetyNumber.safetyNumber).toMatch(/^(\d{5} ){5}\d{5}$/);
    });

    it('§10 the KT binding text and its directory signature verify', async () => {
        expect(ktBinding(v.keyTransparency.key)).toBe(v.keyTransparency.binding);
        const kt = { publicKey: v.keyTransparency.directoryPublicKey, configured: true };
        expect(await verifyKtBinding(v.keyTransparency.key, kt)).toBe(true);
    });
});
