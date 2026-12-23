import { beforeAll, describe, expect, it } from 'vitest';
import {
    decryptFile,
    deriveCallKey,
    deviceEndorsementText,
    identityLinkCode,
    matchesIdentityLinkCode,
    openLinkedIdentity,
    parseIdentityLinkQr,
    matchesIdentityLinkQr,
    verifyDeviceEndorsement,
    initCrypto,
    messageKeyVersion,
    openMessage,
    openSealedKey,
    publicIdentity,
    publicKeyIdFor,
    restoreIdentity,
    safetyNumber,
    verifyIdentityBinding,
    verifyMessageAuthor,
    verifyRoomKey,
    type Identity,
} from './index.js';
import { ktBinding, verifyKtBinding } from './kt.js';
import { validateCertChain } from './pki.js';
import { replayRoster, type SignedRosterEntry } from './roster.js';
import v from '../test-vectors/v2.json' with { type: 'json' };

/**
 * The published test vectors (PROTOCOL.md §14): fixed inputs and the outputs this implementation must
 * reproduce. An independent implementation that passes the same vectors speaks the same protocol.
 */

const fromB64 = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'base64'));
const people = v.identities as Record<'alice' | 'bob', Identity>;

beforeAll(async () => {
    await initCrypto();
});

describe('test vectors v2', () => {
    it('§2 identities are self-consistent and publicKeyId covers both keys', () => {
        for (const id of Object.values(people)) expect(verifyIdentityBinding(id)).toBe(true);
        expect(publicKeyIdFor(v.publicKeyId.ed25519Pub, v.publicKeyId.xwingPub)).toBe(v.publicKeyId.publicKeyId);
    });

    it('§3 a sealed key opens with the recipient identity for its scope only', () => {
        const bob = people[v.sealedKey.recipient as 'bob'];
        expect(openSealedKey(v.sealedKey.envelope, bob, v.sealedKey.scope)).toBe(v.sealedKey.key);
        expect(() => openSealedKey(v.sealedKey.envelope, bob, 'chat:other#1')).toThrow();
    });

    it('§3.2 the key statement verifies with its maker key, for its key, scope and roster head', () => {
        const maker = publicIdentity(people[v.keyStatement.maker as 'alice']);
        const { statement, key, scope, rosterHead } = v.keyStatement;
        expect(statement.h).toBe(rosterHead);
        expect(verifyRoomKey(statement, key, scope, maker)).toBe(true);
        expect(verifyRoomKey(statement, v.file.roomKey.replace('B', 'C'), scope, maker)).toBe(false);
    });

    it('§4 the message decrypts to the padded payload and its author signature verifies', () => {
        expect(messageKeyVersion(v.message.envelope)).toBe(2);
        const opened = openMessage(v.message.envelope, v.message.roomKey, v.message.context);
        expect(opened.payload).toEqual(v.message.payload);
        expect(JSON.stringify(v.message.payload).length).toBeLessThanOrEqual(128);
        const author = publicIdentity(people[v.message.author as 'alice']);
        expect(verifyMessageAuthor(opened, v.message.context, author)).toBe(true);
    });

    it('§5 the file blob matches its hash and decrypts', () => {
        const plain = decryptFile(fromB64(v.file.blob), v.file.roomKey, v.file.scope, v.file.hash);
        expect(Buffer.from(plain).toString('base64')).toBe(v.file.plaintext);
    });

    it('§6 the call key is BLAKE2b-32(label || room key)', () => {
        expect(v.callKey.label).toBe('hushgard-call-e2ee-v1');
        expect(deriveCallKey(v.callKey.roomKey)).toBe(v.callKey.callKey);
    });

    it('§7 the identity backup restores the same identity (Argon2id at the real cost)', () => {
        expect(restoreIdentity(v.backup.passphrase, v.backup.backup)).toEqual(people[v.backup.restores as 'alice']);
        expect(JSON.parse(v.backup.backup)).toMatchObject({ v: 2, alg: 'argon2id' });
    });

    it('§7.1 the sealed identity opens with the link key, and the code and QR name that key', () => {
        const link = v.identityLink;
        const alice = people[link.identity as 'alice'];
        const expected = { linkId: link.linkId, userId: alice.userId, publicKeyId: alice.publicKeyId };
        expect(openLinkedIdentity(link.envelope, link, expected)).toEqual(alice);
        expect(identityLinkCode(link.publicKey)).toBe(link.code);
        expect(matchesIdentityLinkCode(link.code, link.publicKey)).toBe(true);
        const scanned = parseIdentityLinkQr(link.qr)!;
        expect(scanned.linkId).toBe(link.linkId);
        expect(matchesIdentityLinkQr(scanned, link.publicKey)).toBe(true);
    });

    it('§8.1 the endorsement text and signature verify for the device and the signer', () => {
        const { device, endorsement, signer, text } = v.deviceEndorsement;
        expect(deviceEndorsementText(device, endorsement.issuedAt)).toBe(text);
        expect(verifyDeviceEndorsement(endorsement, device, publicIdentity(people[signer as 'alice']))).toBe(true);
    });

    it('§11 the certificate chain validates under its root with the pinned intermediate', async () => {
        const { chain, root, userId, orgId, intermediate, sigPub } = v.certChain;
        expect(await validateCertChain(chain, root, { userId, orgId, intermediate, sigPub })).toBe(true);
        expect(await validateCertChain(chain, root, { userId, orgId: 'another', intermediate, sigPub })).toBe(false);
    });

    it('§9 the safety number is the same from both sides', () => {
        const a = publicIdentity(people[v.safetyNumber.a as 'alice']);
        const b = publicIdentity(people[v.safetyNumber.b as 'bob']);
        expect(safetyNumber(a, b)).toBe(v.safetyNumber.safetyNumber);
        expect(safetyNumber(b, a)).toBe(v.safetyNumber.safetyNumber);
    });

    it('§10 the KT binding text and its directory signature verify', async () => {
        expect(ktBinding(v.keyTransparency.key)).toBe(v.keyTransparency.binding);
        const kt = { publicKey: v.keyTransparency.directoryPublicKey, configured: true };
        expect(await verifyKtBinding(v.keyTransparency.key, kt)).toBe(true);
    });

    it('§13 the signed roster replays to its members and head', async () => {
        const alice = publicIdentity(people.alice);
        const state = await replayRoster(v.roster.log as SignedRosterEntry[], v.roster.chatId, (id) =>
            id === alice.publicKeyId ? alice : undefined,
        );
        expect(state.head).toBe(v.roster.head);
        expect(state.members).toEqual(v.roster.members);
    });
});
