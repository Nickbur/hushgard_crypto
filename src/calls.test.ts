import { beforeAll, describe, expect, it } from 'vitest';
import sodium from 'libsodium-wrappers-sumo';
import {
    acceptsCallKey,
    blobHash,
    callFrameKey,
    callRosterEntryForGuest,
    callRosterEntryForMember,
    callRosterHash,
    deriveCallKey,
    generateCallKey,
    generateGuestCallKeys,
    generateGuestLink,
    generateIdentity,
    generateRoomKey,
    guestJoinTag,
    guestKeyCode,
    guestLinkAccessToken,
    guestLinkFragment,
    initCrypto,
    keyScope,
    openGuestLink,
    openGuestSealedKey,
    openSealedKey,
    parseGuestLinkFragment,
    parseKeyScope,
    publicIdentity,
    sealGuestLink,
    sealKeyTo,
    sealKeyToGuest,
    signCallKey,
    signEd25519,
    signGuestAdmission,
    signGuestEviction,
    signRoomKey,
    textHash,
    verifyCallKey,
    verifyGuestAdmission,
    verifyGuestEviction,
    verifyGuestJoinTag,
    verifyRoomKey,
    type CallKeyStatement,
    type GuestAdmission,
    type GuestCallKeys,
    type GuestKeyDelivery,
    type GuestLink,
    type Identity,
} from './index.js';

let alice: Identity;
let bob: Identity;
let carol: Identity;

beforeAll(async () => {
    await initCrypto();
    alice = generateIdentity('alice-id');
    bob = generateIdentity('bob-id');
    carol = generateIdentity('carol-id');
});

const SCOPE = 'call:k1#1';
const b64 = (u: Uint8Array): string => sodium.to_base64(u, sodium.base64_variants.ORIGINAL);
const fromB64 = (s: string): Uint8Array => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);

/** The same envelope with one byte changed. */
function flipped(envelopeB64: string, at: number, value?: number): string {
    const bytes = fromB64(envelopeB64);
    const i = at < 0 ? bytes.length + at : at;
    bytes[i] = value ?? bytes[i]! ^ 1;
    return b64(bytes);
}

describe('call scopes', () => {
    it('names one epoch of a call', () => {
        expect(keyScope('call', 'k1', 3)).toBe('call:k1#3');
        expect(parseKeyScope('call:k1#3')).toEqual({ kind: 'call', id: 'k1', version: 3 });
    });

    it('starts at epoch 1 and takes no separator in the call id', () => {
        expect(() => keyScope('call', 'k1', 0)).toThrow('whole number');
        expect(() => keyScope('call', 'k#1', 1)).toThrow('call id');
        expect(parseKeyScope('call:k1#0')).toBeNull();
    });

    it('takes no room key statement: a call key has its own', () => {
        const key = generateRoomKey();
        expect(() => signRoomKey(key, SCOPE, alice)).toThrow('chat or topic');
        const statement = signRoomKey(key, 'chat:c1#1', alice);
        expect(verifyRoomKey(statement, key, SCOPE, publicIdentity(alice))).toBe(false);
    });
});

describe('call epoch keys', () => {
    it('are 32 random bytes each', () => {
        const key = generateCallKey();
        expect(fromB64(key)).toHaveLength(32);
        expect(generateCallKey()).not.toBe(key);
    });

    it('reach a participant in the key envelope of that epoch only', () => {
        const key = generateCallKey();
        const envelope = sealKeyTo(key, publicIdentity(bob), SCOPE);
        expect(openSealedKey(envelope, bob, SCOPE)).toBe(key);
        expect(() => openSealedKey(envelope, bob, 'call:k1#2')).toThrow();
        expect(() => openSealedKey(envelope, bob, 'call:k2#1')).toThrow();
        expect(() => openSealedKey(envelope, carol, SCOPE)).toThrow();
    });

    it('are refused at any other length, whoever sealed them', () => {
        const maker = publicIdentity(alice);
        const rosterHash = callRosterHash([]);
        const statement = signCallKey(generateCallKey(), SCOPE, alice, rosterHash);
        for (const bad of ['', b64(new Uint8Array(16)), b64(new Uint8Array(33))]) {
            expect(() => sealKeyTo(bad, publicIdentity(bob), SCOPE)).toThrow('32-byte');
            expect(() => callFrameKey(bad)).toThrow('32-byte');
            expect(() => signCallKey(bad, SCOPE, alice, rosterHash)).toThrow('32-byte');
            expect(() => verifyCallKey(statement, bad, SCOPE, maker)).toThrow('32-byte');
            expect(() => signRoomKey(bad, 'chat:c1#1', alice)).toThrow('32-byte');
        }
    });

    it('are refused on opening when the sender chose another length', () => {
        // A chat envelope relabelled as a call one can't be made, so this seals past `sealKeyTo`.
        const pub = fromB64(bob.xwingPub);
        const { ciphertext, sharedSecret } = sodium.crypto_kem_xwing_enc(pub);
        const wrapKey = sodium.crypto_generichash(32, 'hushgard-key-wrap-v2', sharedSecret);
        const nonce = sodium.randombytes_buf(24);
        const ad = `hushgard-key-wrap-v2|${bob.publicKeyId}|${SCOPE}`;
        const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(new Uint8Array(0), ad, null, nonce, wrapKey);
        const envelope = b64(Uint8Array.from([0x02, ...ciphertext, ...nonce, ...ct]));
        expect(() => openSealedKey(envelope, bob, SCOPE)).toThrow('32-byte');
    });

    it('hands the media library a key derived from the epoch key, not the key itself', () => {
        const key = generateCallKey();
        expect(fromB64(callFrameKey(key))).toHaveLength(32);
        expect(callFrameKey(key)).toBe(callFrameKey(key));
        expect(callFrameKey(key)).not.toBe(key);
        expect(callFrameKey(key)).not.toBe(deriveCallKey(key));
        expect(callFrameKey(generateCallKey())).not.toBe(callFrameKey(key));
    });
});

describe('call rosters', () => {
    it('names members by their key and guests by a hash of theirs', () => {
        const guest = generateGuestCallKeys();
        expect(callRosterEntryForMember(alice)).toBe(`alice-id:${alice.publicKeyId}`);
        expect(callRosterEntryForGuest('g1', guest.publicKey)).toMatch(/^guest:g1:[0-9a-f]{64}$/);
    });

    it('refuses an id or a key that would make an entry read two ways', () => {
        const guest = generateGuestCallKeys();
        for (const userId of ['', 'a:b', 'a|b', 'a\nb', 'a b', '\u0456d', '\u{10000}']) {
            expect(() => callRosterEntryForMember({ userId, publicKeyId: alice.publicKeyId })).toThrow('not an id');
        }
        expect(() => callRosterEntryForGuest('g:1', guest.publicKey)).toThrow('not an id');
        expect(() => callRosterEntryForGuest('g1', b64(new Uint8Array(32)))).toThrow('X-Wing');
        for (const entry of ['', 'a\nb', '\uE000', '\u{10000}']) {
            expect(() => callRosterHash([entry])).toThrow('roster entry');
        }
    });

    it('hashes the sorted set of entries', () => {
        expect(callRosterHash(['b', 'a', 'b'])).toBe(textHash('a\nb'));
        expect(callRosterHash(['a', 'b'])).not.toBe(callRosterHash(['a']));
    });
});

describe('call key statements', () => {
    let key: string;
    let roster: string[];
    let statement: CallKeyStatement;

    beforeAll(() => {
        key = generateCallKey();
        roster = [callRosterEntryForMember(alice), callRosterEntryForMember(bob)];
        statement = signCallKey(key, SCOPE, alice, callRosterHash(roster));
    });

    it('verifies for its key, scope and maker', () => {
        expect(statement).toMatchObject({ by: 'alice-id', k: alice.publicKeyId, r: callRosterHash(roster) });
        expect(verifyCallKey(statement, key, SCOPE, publicIdentity(alice))).toBe(true);
    });

    it('is signed for a call scope and a roster hash only', () => {
        expect(() => signCallKey(key, 'chat:c1#1', alice, callRosterHash(roster))).toThrow('call scope');
        expect(() => signCallKey(key, 'draft:c1', alice, callRosterHash(roster))).toThrow('call scope');
        expect(() => signCallKey(key, SCOPE, alice, '')).toThrow('roster hash');
    });

    it('refuses another key, epoch, call or scope kind', () => {
        const maker = publicIdentity(alice);
        expect(verifyCallKey(statement, generateCallKey(), SCOPE, maker)).toBe(false);
        expect(verifyCallKey(statement, key, 'call:k1#2', maker)).toBe(false);
        expect(verifyCallKey(statement, key, 'call:k2#1', maker)).toBe(false);
        expect(verifyCallKey(statement, key, 'chat:k1#1', maker)).toBe(false);
    });

    it('refuses another maker, a swapped identity key and an edited roster hash', () => {
        const maker = publicIdentity(alice);
        expect(verifyCallKey(statement, key, SCOPE, publicIdentity(bob))).toBe(false);
        expect(verifyCallKey({ ...statement, k: bob.publicKeyId }, key, SCOPE, maker)).toBe(false);
        expect(verifyCallKey(statement, key, SCOPE, { ...maker, xwingPub: bob.xwingPub })).toBe(false);
        expect(verifyCallKey({ ...statement, r: callRosterHash([]) }, key, SCOPE, maker)).toBe(false);
    });

    it('is accepted when the maker and the reader are in the roster it names', () => {
        expect(acceptsCallKey(statement, key, SCOPE, publicIdentity(alice), [...roster].reverse(), bob)).toBe(true);
    });

    it('is refused when the statement does not verify', () => {
        expect(acceptsCallKey(statement, key, 'call:k1#2', publicIdentity(alice), roster, bob)).toBe(false);
    });

    it('is refused from a maker who is not a participant', () => {
        const theirs = signCallKey(key, SCOPE, carol, callRosterHash(roster));
        expect(acceptsCallKey(theirs, key, SCOPE, publicIdentity(carol), roster, bob)).toBe(false);
    });

    it('is refused by a reader who is not in the roster', () => {
        expect(acceptsCallKey(statement, key, SCOPE, publicIdentity(alice), roster, carol)).toBe(false);
    });

    it('is refused when the reader observes other participants than it was made for', () => {
        const observed = [...roster, callRosterEntryForMember(carol)];
        expect(acceptsCallKey(statement, key, SCOPE, publicIdentity(alice), observed, bob)).toBe(false);
    });
});

describe('guest link fragments', () => {
    let link: GuestLink;

    beforeAll(() => {
        link = generateGuestLink();
    });

    it('carries a 32-byte secret and the link public key', () => {
        expect(link.secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(link.publicKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(fromB64(link.signingKey)).toHaveLength(64);
        expect(generateGuestLink().secret).not.toBe(link.secret);
        expect(guestLinkFragment(link)).toBe(`${link.secret}.${link.publicKey}`);
    });

    it('is read back with or without the hash sign, and never gives the signing key', () => {
        const fragment = guestLinkFragment(link);
        const read = { secret: link.secret, publicKey: link.publicKey };
        expect(parseGuestLinkFragment(fragment)).toEqual(read);
        expect(parseGuestLinkFragment(`#${fragment}`)).toEqual(read);
    });

    it('refuses a fragment that is cut, extended or of another kind', () => {
        const fragment = guestLinkFragment(link);
        for (const bad of [
            '',
            link.secret,
            `.${link.publicKey}`,
            `${link.secret}.`,
            `${fragment}.x`,
            fragment.slice(0, -4),
            `c2hvcnQ.${link.publicKey}`,
            `${link.secret}.not base64url!`,
        ]) {
            expect(parseGuestLinkFragment(bad)).toBeNull();
        }
    });

    it('gives the server an access token that says nothing about the other keys', () => {
        expect(guestLinkAccessToken(link.secret)).toMatch(/^[0-9a-f]{64}$/);
        expect(guestLinkAccessToken(generateGuestLink().secret)).not.toBe(guestLinkAccessToken(link.secret));
    });

    it('refuses a secret of another length or alphabet', () => {
        expect(() => guestLinkAccessToken('c2hvcnQ')).toThrow('guest link secret');
        expect(() => guestLinkAccessToken('')).toThrow('guest link secret');
        expect(() => guestLinkAccessToken('not base64url!')).toThrow();
    });
});

describe('guest link records', () => {
    let link: GuestLink;
    let roomKey: string;
    let sealed: string;

    beforeAll(() => {
        link = generateGuestLink();
        roomKey = generateRoomKey();
        sealed = sealGuestLink(link, roomKey, 'chat:c1#2', 'l1');
    });

    const openRecord = (scope = 'chat:c1#2', linkId = 'l1', publicKey = link.publicKey, key = roomKey): GuestLink =>
        openGuestLink(sealed, key, scope, linkId, publicKey);

    it('gives a member the whole link back', () => {
        expect(openRecord()).toEqual(link);
    });

    it('does not open under a newer chat key version: the link died with the old one', () => {
        const newest = generateRoomKey();
        expect(() => openRecord('chat:c1#3', 'l1', link.publicKey, newest)).toThrow();
        expect(() => openRecord('chat:c1#3')).toThrow();
    });

    it('refuses another chat, link id, public key or damage', () => {
        expect(() => openRecord('chat:c2#2')).toThrow();
        expect(() => openRecord('chat:c1#2', 'l2')).toThrow();
        expect(() => openRecord('chat:c1#2', 'l1', generateGuestLink().publicKey)).toThrow();
        expect(() => openGuestLink(flipped(sealed, -1), roomKey, 'chat:c1#2', 'l1', link.publicKey)).toThrow();
    });

    it('refuses a record that names a public key other than the one it holds', () => {
        const other = generateGuestLink().publicKey;
        const mixed = sealGuestLink({ ...link, publicKey: other }, roomKey, 'chat:c1#2', 'l1');
        expect(() => openGuestLink(mixed, roomKey, 'chat:c1#2', 'l1', other)).toThrow('another key');
    });

    it('refuses a record of another size', () => {
        const short = sealGuestLink({ ...link, signingKey: b64(new Uint8Array(16)) }, roomKey, 'chat:c1#2', 'l1');
        expect(() => openGuestLink(short, roomKey, 'chat:c1#2', 'l1', link.publicKey)).toThrow(
            'not a guest link record',
        );
    });

    it('is sealed under a chat key version only', () => {
        for (const scope of ['topic:t1#1', SCOPE, 'draft:c1']) {
            expect(() => sealGuestLink(link, roomKey, scope, 'l1')).toThrow('chat key version');
        }
    });
});

describe('guest joins and admissions', () => {
    let link: GuestLink;
    let guest: GuestCallKeys;
    let admission: GuestAdmission;
    let signature: string;

    beforeAll(() => {
        link = generateGuestLink();
        guest = generateGuestCallKeys();
        admission = {
            callId: 'k1',
            linkId: 'l1',
            guestId: 'g1',
            guestPublicKey: guest.publicKey,
            displayName: 'Olena',
        };
        signature = signGuestAdmission(admission, link.signingKey);
    });

    const tag = (name = 'Olena'): string => guestJoinTag(link.secret, 'l1', 'g1', name, guest.publicKey);

    it('verifies the join of a guest who holds the secret', () => {
        expect(verifyGuestJoinTag(tag(), link.secret, 'l1', 'g1', 'Olena', guest.publicKey)).toBe(true);
    });

    it('covers a name with separators in it', () => {
        expect(verifyGuestJoinTag(tag('A|B'), link.secret, 'l1', 'g1', 'A|B', guest.publicKey)).toBe(true);
    });

    it('refuses another secret, link, guest, name or key', () => {
        const other = generateGuestCallKeys().publicKey;
        const good = tag();
        const check = (s: string, linkId: string, id: string, name: string, pub: string): boolean =>
            verifyGuestJoinTag(good, s, linkId, id, name, pub);
        expect(check(generateGuestLink().secret, 'l1', 'g1', 'Olena', guest.publicKey)).toBe(false);
        expect(check(link.secret, 'l2', 'g1', 'Olena', guest.publicKey)).toBe(false);
        expect(check(link.secret, 'l1', 'g2', 'Olena', guest.publicKey)).toBe(false);
        expect(check(link.secret, 'l1', 'g1', 'Olga', guest.publicKey)).toBe(false);
        expect(check(link.secret, 'l1', 'g1', 'Olena', other)).toBe(false);
    });

    it('refuses a tampered, cut or malformed tag', () => {
        const check = (t: string): boolean => verifyGuestJoinTag(t, link.secret, 'l1', 'g1', 'Olena', guest.publicKey);
        expect(check(flipped(tag(), 0))).toBe(false);
        expect(check(b64(fromB64(tag()).subarray(0, 16)))).toBe(false);
        expect(check('%%%')).toBe(false);
    });

    it('refuses malformed inputs instead of throwing while verifying', () => {
        expect(verifyGuestJoinTag(tag(), link.secret, 'l|1', 'g1', 'Olena', guest.publicKey)).toBe(false);
        expect(verifyGuestJoinTag(tag(), 'short', 'l1', 'g1', 'Olena', guest.publicKey)).toBe(false);
        const short = b64(new Uint8Array(32));
        expect(() => guestJoinTag(link.secret, 'l1', 'g1', 'Olena', short)).toThrow('X-Wing');
    });

    it('admits a guest under the link signing key', () => {
        expect(verifyGuestAdmission(signature, admission, link.publicKey)).toBe(true);
    });

    it('refuses an admission for another call, link, guest or guest key', () => {
        const other = generateGuestCallKeys().publicKey;
        for (const changed of [{ callId: 'k2' }, { linkId: 'l2' }, { guestId: 'g2' }, { guestPublicKey: other }]) {
            expect(verifyGuestAdmission(signature, { ...admission, ...changed }, link.publicKey)).toBe(false);
        }
    });

    it('refuses the same admission under another name', () => {
        // The guest's join can be tagged anew by any link holder, so the name has to be part of what the host signed.
        const retagged = tag('Olga');
        expect(verifyGuestJoinTag(retagged, link.secret, 'l1', 'g1', 'Olga', guest.publicKey)).toBe(true);
        expect(verifyGuestAdmission(signature, { ...admission, displayName: 'Olga' }, link.publicKey)).toBe(false);
    });

    it('refuses an admission signed by someone who does not hold the link signing key', () => {
        // A guest, or the server, can make a key pair of its own but not this link's.
        const forged = signGuestAdmission(admission, generateGuestLink().signingKey);
        expect(verifyGuestAdmission(forged, admission, link.publicKey)).toBe(false);
        expect(verifyGuestAdmission(tag(), admission, link.publicKey)).toBe(false);
    });

    it('refuses malformed admissions instead of throwing while verifying', () => {
        expect(verifyGuestAdmission('%%%', admission, link.publicKey)).toBe(false);
        expect(verifyGuestAdmission(signature, admission, 'short')).toBe(false);
        expect(verifyGuestAdmission(signature, { ...admission, callId: 'k|1' }, link.publicKey)).toBe(false);
        expect(() => signGuestAdmission({ ...admission, guestId: '' }, link.signingKey)).toThrow('not an id');
    });
});

describe('guest key codes', () => {
    let guest: GuestCallKeys;

    beforeAll(() => {
        guest = generateGuestCallKeys();
    });

    it('are 16 characters that the guest page and the lobby derive alike', () => {
        const code = guestKeyCode('l1', 'g1', guest.publicKey);
        expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{16}$/);
        expect(guestKeyCode('l1', 'g1', guest.publicKey)).toBe(code);
    });

    it('show a swapped key, another guest id or another link', () => {
        const code = guestKeyCode('l1', 'g1', guest.publicKey);
        expect(guestKeyCode('l1', 'g1', generateGuestCallKeys().publicKey)).not.toBe(code);
        expect(guestKeyCode('l1', 'g2', guest.publicKey)).not.toBe(code);
        expect(guestKeyCode('l2', 'g1', guest.publicKey)).not.toBe(code);
    });

    it('take a guest key and ids without separators only', () => {
        expect(() => guestKeyCode('l1', 'g1', b64(new Uint8Array(32)))).toThrow('X-Wing');
        expect(() => guestKeyCode('l|1', 'g1', guest.publicKey)).toThrow('not an id');
        expect(() => guestKeyCode('l1', '', guest.publicKey)).toThrow('not an id');
    });
});

describe('guest evictions', () => {
    const gone = { callId: 'k1', linkId: 'l1', guestId: 'g1' };
    let link: GuestLink;
    let signature: string;

    beforeAll(() => {
        link = generateGuestLink();
        signature = signGuestEviction(gone, link.signingKey);
    });

    it('verifies under the link signing key', () => {
        expect(verifyGuestEviction(signature, gone, link.publicKey)).toBe(true);
    });

    it('refuses another call, link or guest, and another signer', () => {
        for (const changed of [{ callId: 'k2' }, { linkId: 'l2' }, { guestId: 'g2' }]) {
            expect(verifyGuestEviction(signature, { ...gone, ...changed }, link.publicKey)).toBe(false);
        }
        const forged = signGuestEviction(gone, generateGuestLink().signingKey);
        expect(verifyGuestEviction(forged, gone, link.publicKey)).toBe(false);
    });

    it('is not an admission, and an admission is not an eviction', () => {
        const guestPublicKey = generateGuestCallKeys().publicKey;
        const admission = { ...gone, guestPublicKey, displayName: 'Olena' };
        expect(verifyGuestAdmission(signature, admission, link.publicKey)).toBe(false);
        const admitted = signGuestAdmission(admission, link.signingKey);
        expect(verifyGuestEviction(admitted, gone, link.publicKey)).toBe(false);
    });

    it('refuses malformed input', () => {
        expect(verifyGuestEviction('%%%', gone, link.publicKey)).toBe(false);
        expect(verifyGuestEviction(signature, gone, 'short')).toBe(false);
        expect(verifyGuestEviction(signature, { ...gone, guestId: 'g|1' }, link.publicKey)).toBe(false);
        expect(() => signGuestEviction({ ...gone, callId: '' }, link.signingKey)).toThrow('not an id');
    });
});

describe('call keys for guests', () => {
    let link: GuestLink;
    let guest: GuestCallKeys;
    let key: string;
    let delivery: GuestKeyDelivery;

    beforeAll(() => {
        link = generateGuestLink();
        guest = generateGuestCallKeys();
        key = generateCallKey();
        delivery = seal(key);
    });

    function seal(epochKey: string, signingKey = link.signingKey, scope = SCOPE): GuestKeyDelivery {
        return sealKeyToGuest(epochKey, { guestId: 'g1', publicKey: guest.publicKey }, scope, signingKey);
    }

    const openIt = (d = delivery, keys = guest, guestId = 'g1', scope = SCOPE, publicKey = link.publicKey): string =>
        openGuestSealedKey(d, keys, guestId, scope, publicKey);

    it('opens for the guest it was sealed to', () => {
        expect(openIt()).toBe(key);
    });

    it('refuses a key that another guest, a leaver or the server sealed and signed with their own key', () => {
        const forged = seal(generateCallKey(), generateGuestLink().signingKey);
        expect(() => openIt(forged)).toThrow('not signed');
    });

    it('refuses an envelope put under the signature of another delivery', () => {
        const forged = seal(generateCallKey(), generateGuestLink().signingKey);
        expect(() => openIt({ envelope: forged.envelope, signature: delivery.signature })).toThrow('not signed');
        expect(() => openIt({ envelope: delivery.envelope, signature: '' })).toThrow('not signed');
    });

    it('refuses another epoch, call or guest id', () => {
        expect(() => openIt(delivery, guest, 'g1', 'call:k1#2')).toThrow('not signed');
        expect(() => openIt(delivery, guest, 'g1', 'call:k2#1')).toThrow('not signed');
        expect(() => openIt(delivery, guest, 'g2')).toThrow('not signed');
        expect(() => openIt(delivery, guest, 'g1', SCOPE, generateGuestLink().publicKey)).toThrow('not signed');
        expect(() => openIt(delivery, guest, 'g1', SCOPE, 'c2hvcnQ')).toThrow('guest link key');
    });

    it('does not open for another guest, even validly signed', () => {
        const other = generateGuestCallKeys();
        expect(() => openIt(delivery, other)).toThrow();
        expect(() => openIt(delivery, { ...guest, publicKey: other.publicKey })).toThrow();
    });

    it('refuses a damaged envelope', () => {
        expect(() => openIt({ ...delivery, envelope: flipped(delivery.envelope, -1) })).toThrow('not signed');
    });

    it('takes a 32-byte key only, on both ends', () => {
        for (const bad of ['', b64(new Uint8Array(16)), b64(new Uint8Array(33))]) {
            expect(() => seal(bad)).toThrow('32-byte');
        }
        // A member who seals something else to the guest signs it properly and is still refused.
        const envelope = sealedRaw(guest.publicKey, new Uint8Array(16));
        const signature = signEd25519(
            `hushgard-guest-key-v1|${SCOPE}|g1|${blobHash(fromB64(envelope))}`,
            link.signingKey,
        );
        expect(() => openIt({ envelope, signature })).toThrow('32-byte');
    });

    it('never gives a guest a chat or topic key', () => {
        for (const scope of ['chat:c1#1', 'topic:t1#1', 'draft:c1']) {
            expect(() => seal(key, link.signingKey, scope)).toThrow('call keys only');
            expect(() => openIt(delivery, guest, 'g1', scope)).toThrow('call keys only');
        }
    });

    it('cannot be opened as a member envelope, even relabelled', () => {
        const me = { ...alice, xwingSeed: guest.seed, xwingPub: guest.publicKey };
        expect(() => openSealedKey(delivery.envelope, me, SCOPE)).toThrow('not a v2 key envelope');
        expect(() => openSealedKey(flipped(delivery.envelope, 0, 0x02), me, SCOPE)).toThrow();
    });

    it('does not take a member envelope, even signed for the guest', () => {
        const envelope = sealKeyTo(key, publicIdentity(bob), SCOPE);
        const signature = signEd25519(
            `hushgard-guest-key-v1|${SCOPE}|g1|${blobHash(fromB64(envelope))}`,
            link.signingKey,
        );
        const keys = { publicKey: bob.xwingPub, seed: bob.xwingSeed };
        expect(() => openIt({ envelope, signature }, keys)).toThrow('not a guest key envelope');
    });
});

/** A guest envelope written past `sealKeyToGuest`, by someone who seals whatever they like. */
function sealedRaw(xwingPubB64: string, plaintext: Uint8Array): string {
    const pub = fromB64(xwingPubB64);
    const { ciphertext, sharedSecret } = sodium.crypto_kem_xwing_enc(pub);
    const wrapKey = sodium.crypto_generichash(32, 'hushgard-guest-key-wrap-v1', sharedSecret);
    const hash = sodium.to_hex(sodium.crypto_generichash(32, pub, null));
    const ad = `hushgard-guest-key-wrap-v1|guest:${hash}|${SCOPE}`;
    const nonce = sodium.randombytes_buf(24);
    const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, ad, null, nonce, wrapKey);
    return b64(Uint8Array.from([0x03, ...ciphertext, ...nonce, ...ct]));
}
