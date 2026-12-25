import { beforeAll, describe, expect, it } from 'vitest';
import sodium from 'libsodium-wrappers-sumo';
import {
    deriveBotInbox,
    generateIdentity,
    generateRoomKey,
    initCrypto,
    openBotInbox,
    openSealedKey,
    publicIdentity,
    sealKeyTo,
    sealToBotInbox,
    type BotInbox,
    type Identity,
} from './index.js';

const TEXT = 'Build 214 failed on main: 2 tests, see the log';
let roomKey: string;
let inbox: BotInbox;
let envelope: string;
let bob: Identity;

beforeAll(async () => {
    await initCrypto();
    roomKey = generateRoomKey();
    inbox = deriveBotInbox(roomKey, 'c1', 2);
    envelope = sealToBotInbox(TEXT, inbox.publicKey, 'c1', 2, 'm1');
    bob = generateIdentity('bob-id');
});

const b64 = (u: Uint8Array): string => sodium.to_base64(u, sodium.base64_variants.ORIGINAL);
const fromB64 = (s: string): Uint8Array => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);

describe('bot inbox keys', () => {
    it('are the same for every member who holds the key version', () => {
        expect(deriveBotInbox(roomKey, 'c1', 2)).toEqual(inbox);
        expect(fromB64(inbox.publicKey)).toHaveLength(1216);
        expect(fromB64(inbox.secretKey)).toHaveLength(32);
    });

    it('differ by room key, chat and version', () => {
        const others = [
            deriveBotInbox(generateRoomKey(), 'c1', 2),
            deriveBotInbox(roomKey, 'c2', 2),
            deriveBotInbox(roomKey, 'c1', 3),
        ];
        for (const other of others) expect(other.publicKey).not.toBe(inbox.publicKey);
    });

    it('takes a 32-byte room key only', () => {
        for (const bad of ['', b64(new Uint8Array(16)), b64(new Uint8Array(64))]) {
            expect(() => deriveBotInbox(bad, 'c1', 1)).toThrow('32-byte');
            expect(() => openBotInbox(envelope, bad, 'c1', 2, 'm1')).toThrow('32-byte');
        }
    });

    it('needs a chat id and a key version', () => {
        expect(() => deriveBotInbox(roomKey, 'c#1', 1)).toThrow('chat');
        expect(() => deriveBotInbox(roomKey, 'c1', 0)).toThrow('key version');
    });
});

describe('sealed bot texts', () => {
    it('open for a member with the room key', () => {
        expect(openBotInbox(envelope, roomKey, 'c1', 2, 'm1')).toBe(TEXT);
    });

    it('keep any text as it came', () => {
        for (const text of ['', 'Звіт за тиждень готовий\n- 12 | 3']) {
            const sealed = sealToBotInbox(text, inbox.publicKey, 'c1', 2, 'm2');
            expect(openBotInbox(sealed, roomKey, 'c1', 2, 'm2')).toBe(text);
        }
    });

    it('refuse another message, chat, version or room key', () => {
        expect(() => openBotInbox(envelope, roomKey, 'c1', 2, 'm2')).toThrow();
        expect(() => openBotInbox(envelope, roomKey, 'c2', 2, 'm1')).toThrow();
        expect(() => openBotInbox(envelope, roomKey, 'c1', 3, 'm1')).toThrow();
        expect(() => openBotInbox(envelope, generateRoomKey(), 'c1', 2, 'm1')).toThrow();
    });

    it('stay bound to the chat they were sealed for when the server labels them otherwise', () => {
        const crossed = sealToBotInbox(TEXT, inbox.publicKey, 'c2', 2, 'm1');
        expect(() => openBotInbox(crossed, roomKey, 'c1', 2, 'm1')).toThrow();
        expect(() => openBotInbox(crossed, roomKey, 'c2', 2, 'm1')).toThrow();
    });

    it('refuse a damaged envelope', () => {
        const bytes = fromB64(envelope);
        bytes[bytes.length - 1]! ^= 1;
        expect(() => openBotInbox(b64(bytes), roomKey, 'c1', 2, 'm1')).toThrow();
    });

    it('are not key envelopes, and a key envelope is not a bot text', () => {
        const me = { ...bob, xwingSeed: inbox.secretKey };
        expect(() => openSealedKey(envelope, me, 'chat:c1#2')).toThrow('not a v2 key envelope');
        const keyEnvelope = sealKeyTo(roomKey, publicIdentity(bob), 'chat:c1#2');
        expect(() => openBotInbox(keyEnvelope, roomKey, 'c1', 2, 'm1')).toThrow('not a bot inbox envelope');
    });

    it('are sealed only to an X-Wing key, for a message id without separators', () => {
        expect(() => sealToBotInbox(TEXT, b64(new Uint8Array(32)), 'c1', 2, 'm1')).toThrow('X-Wing');
        expect(() => sealToBotInbox(TEXT, inbox.publicKey, 'c1', 2, 'm|1')).toThrow('not an id');
        expect(() => sealToBotInbox(TEXT, inbox.publicKey, 'c1', 2, '')).toThrow('not an id');
    });
});
