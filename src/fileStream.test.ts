import { beforeAll, describe, expect, it } from 'vitest';
import sodium from 'libsodium-wrappers-sumo';
import {
    blobHash,
    createFileDecryptor,
    createFileEncryptor,
    createFileHashCheck,
    FILE_STREAM_CHUNK,
    generateRoomKey,
    initCrypto,
    newFileKey,
} from './index.js';

beforeAll(async () => {
    await initCrypto();
});

const SCOPE = 'chat:c1#1';
/** Most cases use a small chunk, so that they stay quick: the format is the same at any chunk size. */
const CHUNK = 16;

const fromB64 = (s: string): Uint8Array => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);

function bytes(length: number, from = 0): Uint8Array {
    return Uint8Array.from({ length }, (_, i) => (from + i * 7) % 251);
}

function split(data: Uint8Array, chunkSize: number): Uint8Array[] {
    const count = Math.max(1, Math.ceil(data.length / chunkSize));
    return Array.from({ length: count }, (_, i) => data.subarray(i * chunkSize, (i + 1) * chunkSize));
}

function seal(data: Uint8Array, key: string, chunkSize = CHUNK, scope = SCOPE) {
    const encryptor = createFileEncryptor(key, scope, chunkSize);
    const chunks = split(data, chunkSize);
    const parts = chunks.map((chunk, i) => encryptor.push(chunk, i === chunks.length - 1));
    return { header: encryptor.header, hash: encryptor.hash(), parts };
}

type Sealed = ReturnType<typeof seal>;

function reader(file: Sealed, key: string, parts = file.parts.length, scope = SCOPE) {
    return createFileDecryptor(key, scope, file.header, file.hash, parts, CHUNK);
}

function open(file: Sealed, key: string, chunkSize = CHUNK, scope = SCOPE): Uint8Array {
    const decryptor = createFileDecryptor(key, scope, file.header, file.hash, file.parts.length, chunkSize);
    const plain = file.parts.map((part) => decryptor.push(part));
    decryptor.final();
    return Uint8Array.from(Buffer.concat(plain));
}

/**
 * A stream written past the encryptor, by someone who holds the key: any chunks with any tags, under a fresh
 * header or under the header of an existing file.
 */
function forge(key: string, chunks: { data: Uint8Array; tag: number }[], headerB64?: string) {
    const raw = fromB64(key);
    const pushed = headerB64
        ? {
              state: sodium.crypto_secretstream_xchacha20poly1305_init_pull(fromB64(headerB64), raw),
              header: fromB64(headerB64),
          }
        : sodium.crypto_secretstream_xchacha20poly1305_init_push(raw);
    const parts = chunks.map(({ data, tag }) =>
        sodium.crypto_secretstream_xchacha20poly1305_push(pushed.state, data, `hushgard-file-v3|${SCOPE}`, tag),
    );
    const header = sodium.to_base64(pushed.header, sodium.base64_variants.ORIGINAL);
    return { header, parts, hash: blobHash(Uint8Array.from(Buffer.concat([pushed.header, ...parts]))) };
}

const message = (data: Uint8Array) => ({ data, tag: sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE });
const final = (data: Uint8Array) => ({ data, tag: sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL });

describe('streamed files: round trips', () => {
    it.each([
        ['an empty file', 0, 1],
        ['less than a chunk', 5, 1],
        ['exactly one chunk', CHUNK, 1],
        ['whole chunks only', CHUNK * 3, 3],
        ['a short last chunk', CHUNK * 2 + 3, 3],
    ])('%s', (_name, length, count) => {
        const key = generateRoomKey();
        const file = seal(bytes(length), key);
        expect(file.parts).toHaveLength(count);
        expect(open(file, key)).toEqual(bytes(length));
    });

    it('uses 4 MiB chunks unless told otherwise', () => {
        const key = generateRoomKey();
        const data = bytes(FILE_STREAM_CHUNK * 2 + 10);
        const encryptor = createFileEncryptor(key, SCOPE);
        const parts = split(data, FILE_STREAM_CHUNK).map((chunk, i) => encryptor.push(chunk, i === 2));
        const overhead = sodium.crypto_secretstream_xchacha20poly1305_ABYTES;
        expect(FILE_STREAM_CHUNK).toBe(4_194_304);
        expect(parts.map((part) => part.length)).toEqual([
            FILE_STREAM_CHUNK + overhead,
            FILE_STREAM_CHUNK + overhead,
            10 + overhead,
        ]);
        const decryptor = createFileDecryptor(key, SCOPE, encryptor.header, encryptor.hash(), parts.length);
        const plain = Buffer.concat(parts.map((part) => decryptor.push(part)));
        decryptor.final();
        expect(plain.equals(data)).toBe(true);
    });

    it('reads a file of exactly one 4 MiB chunk', () => {
        const key = generateRoomKey();
        const data = bytes(FILE_STREAM_CHUNK);
        const file = seal(data, key, FILE_STREAM_CHUNK);
        expect(file.parts).toHaveLength(1);
        expect(Buffer.from(open(file, key, FILE_STREAM_CHUNK)).equals(data)).toBe(true);
    });

    it('hashes the header and every part in order', () => {
        const file = seal(bytes(40), generateRoomKey());
        expect(file.hash).toBe(blobHash(Uint8Array.from(Buffer.concat([fromB64(file.header), ...file.parts]))));
    });

    it('starts every file under a fresh header, so the same bytes never encrypt the same way', () => {
        const key = generateRoomKey();
        const a = seal(bytes(8), key);
        const b = seal(bytes(8), key);
        expect(a.header).not.toBe(b.header);
        expect(a.parts[0]).not.toEqual(b.parts[0]);
    });

    it('works under a key of its own, as files in high-security chats do', () => {
        const key = newFileKey();
        expect(fromB64(key)).toHaveLength(32);
        expect(newFileKey()).not.toBe(key);
        const file = seal(bytes(20), key, CHUNK, 'mls:c9');
        expect(open(file, key, CHUNK, 'mls:c9')).toEqual(bytes(20));
    });
});

describe('streamed files: what the writer refuses', () => {
    it('refuses a chunk over the chunk size, and a short one before the last, and stays usable', () => {
        const key = generateRoomKey();
        const encryptor = createFileEncryptor(key, SCOPE, CHUNK);
        expect(() => encryptor.push(bytes(CHUNK + 1), true)).toThrow('exactly the chunk size');
        expect(() => encryptor.push(bytes(CHUNK - 1), false)).toThrow('exactly the chunk size');
        const part = encryptor.push(bytes(3), true);
        const file = { header: encryptor.header, hash: encryptor.hash(), parts: [part] };
        expect(open(file, key)).toEqual(bytes(3));
    });

    it('refuses more than 4 MiB at once', () => {
        const encryptor = createFileEncryptor(generateRoomKey(), SCOPE);
        expect(() => encryptor.push(new Uint8Array(FILE_STREAM_CHUNK + 1), true)).toThrow('none is larger');
    });

    it('refuses an empty chunk after others', () => {
        const encryptor = createFileEncryptor(generateRoomKey(), SCOPE, CHUNK);
        encryptor.push(bytes(CHUNK), false);
        expect(() => encryptor.push(new Uint8Array(0), true)).toThrow('only an empty file');
    });

    it('refuses a chunk after the last one', () => {
        const encryptor = createFileEncryptor(generateRoomKey(), SCOPE, CHUNK);
        encryptor.push(bytes(2), true);
        expect(() => encryptor.push(bytes(2), true)).toThrow('already in');
    });

    it('has no hash before the last chunk, and the same one every time after it', () => {
        const encryptor = createFileEncryptor(generateRoomKey(), SCOPE, CHUNK);
        expect(() => encryptor.hash()).toThrow('once the last chunk is in');
        encryptor.push(bytes(CHUNK), false);
        expect(() => encryptor.hash()).toThrow('once the last chunk is in');
        encryptor.push(bytes(1), true);
        expect(encryptor.hash()).toMatch(/^[0-9a-f]{64}$/);
        expect(encryptor.hash()).toBe(encryptor.hash());
    });

    it('refuses a key that is not 32 bytes, for writing and reading', () => {
        const { header, hash } = seal(bytes(1), generateRoomKey());
        for (const bad of ['', 'AAAA', Buffer.from(bytes(16)).toString('base64')]) {
            expect(() => createFileEncryptor(bad, SCOPE)).toThrow('32-byte');
            expect(() => createFileDecryptor(bad, SCOPE, header, hash, 1)).toThrow('32-byte');
        }
    });

    it.each([0, -1, 1.5, FILE_STREAM_CHUNK + 1])('refuses a chunk size of %s', (chunkSize) => {
        const key = generateRoomKey();
        const { header, hash } = seal(bytes(1), key);
        expect(() => createFileEncryptor(key, SCOPE, chunkSize)).toThrow('chunk size');
        expect(() => createFileDecryptor(key, SCOPE, header, hash, 1, chunkSize)).toThrow('chunk size');
    });
});

describe('streamed files: what the reader refuses', () => {
    const key = () => generateRoomKey();

    it('a header of the wrong length', () => {
        const k = key();
        const { hash } = seal(bytes(1), k);
        expect(() => createFileDecryptor(k, SCOPE, 'AAAA', hash, 1)).toThrow('not a streamed file header');
    });

    it.each([0, -1, 1.5, Number.NaN])('a part count of %s', (parts) => {
        const k = key();
        const { header, hash } = seal(bytes(1), k);
        expect(() => createFileDecryptor(k, SCOPE, header, hash, parts)).toThrow('at least one part');
    });

    it('a tampered part', () => {
        const k = key();
        const file = seal(bytes(40), k);
        file.parts[1]![3]! ^= 1;
        const decryptor = reader(file, k);
        decryptor.push(file.parts[0]!);
        expect(() => decryptor.push(file.parts[1]!)).toThrow('altered');
    });

    it('parts in another order', () => {
        const k = key();
        const file = seal(bytes(40), k);
        expect(() => reader(file, k).push(file.parts[1]!)).toThrow('altered, moved');
    });

    it('a part of another file under the same key', () => {
        const k = key();
        const file = seal(bytes(40), k);
        const other = seal(bytes(40), k);
        expect(() => reader(file, k).push(other.parts[0]!)).toThrow('altered, moved');
    });

    it('another chat', () => {
        const k = key();
        const file = seal(bytes(5), k);
        expect(() => reader(file, k, 1, 'chat:c2#1').push(file.parts[0]!)).toThrow('another chat or key');
    });

    it('another key', () => {
        const file = seal(bytes(5), key());
        expect(() => reader(file, key()).push(file.parts[0]!)).toThrow('another chat or key');
    });

    it('a truncated stream: parts that never arrive', () => {
        const k = key();
        const file = seal(bytes(40), k);
        const decryptor = reader(file, k);
        decryptor.push(file.parts[0]!);
        decryptor.push(file.parts[1]!);
        expect(() => decryptor.final()).toThrow('parts are missing');
    });

    it('a truncated stream: a part count that stops short of the final tag', () => {
        const k = key();
        const file = seal(bytes(40), k);
        const decryptor = reader(file, k, 2);
        decryptor.push(file.parts[0]!);
        expect(() => decryptor.push(file.parts[1]!)).toThrow('cut short');
    });

    it('a stream that never says it ended', () => {
        const k = key();
        const file = forge(k, [message(bytes(CHUNK)), message(bytes(4))]);
        const decryptor = reader(file, k);
        decryptor.push(file.parts[0]!);
        expect(() => decryptor.push(file.parts[1]!)).toThrow('cut short');
    });

    it('a final tag before the last part', () => {
        const k = key();
        const file = seal(bytes(CHUNK), k);
        expect(() => reader(file, k, 2).push(file.parts[0]!)).toThrow('ends before its last part');
    });

    it('a tag the format does not use', () => {
        const k = key();
        const rekey = { data: bytes(CHUNK), tag: sodium.crypto_secretstream_xchacha20poly1305_TAG_REKEY };
        const file = forge(k, [rekey, final(bytes(4))]);
        expect(() => reader(file, k).push(file.parts[0]!)).toThrow('ends before its last part');
    });

    it('a part after the last one', () => {
        const k = key();
        const file = seal(bytes(5), k);
        const decryptor = reader(file, k);
        decryptor.push(file.parts[0]!);
        expect(() => decryptor.push(file.parts[0]!)).toThrow('more parts than its message names');
    });

    it('a part larger than the chunk size, last or not', () => {
        const k = key();
        const file = forge(k, [final(bytes(CHUNK + 1))]);
        expect(() => reader(file, k).push(file.parts[0]!)).toThrow('wrong size');
        expect(() => reader(file, k, 2).push(file.parts[0]!)).toThrow('wrong size');
    });

    it('a short part before the last', () => {
        const k = key();
        const file = forge(k, [message(bytes(CHUNK - 1)), final(bytes(4))]);
        expect(() => reader(file, k).push(file.parts[0]!)).toThrow('wrong size');
    });

    it('a part too short to hold anything', () => {
        const k = key();
        const file = seal(bytes(5), k);
        expect(() => reader(file, k).push(file.parts[0]!.subarray(0, 8))).toThrow('wrong size');
    });

    it('an empty chunk at the end of a file that is not empty', () => {
        const k = key();
        const file = forge(k, [message(bytes(CHUNK)), final(new Uint8Array(0))]);
        const decryptor = reader(file, k);
        decryptor.push(file.parts[0]!);
        expect(() => decryptor.push(file.parts[1]!)).toThrow('wrong size');
    });

    it('another valid stream written under the same key and header, only at the end', () => {
        const k = key();
        const file = seal(bytes(20), k);
        const swapped = forge(k, [message(bytes(CHUNK, 100)), final(bytes(4, 100))], file.header);
        const decryptor = reader(file, k);
        expect(decryptor.push(swapped.parts[0]!)).toEqual(bytes(CHUNK, 100));
        expect(decryptor.push(swapped.parts[1]!)).toEqual(bytes(4, 100));
        expect(() => decryptor.final()).toThrow('does not match');
    });

    it('a hash that is not of this file', () => {
        const k = key();
        const file = seal(bytes(5), k);
        const decryptor = reader({ ...file, hash: blobHash(bytes(5)) }, k);
        decryptor.push(file.parts[0]!);
        expect(() => decryptor.final()).toThrow('does not match');
    });

    it('anything after final()', () => {
        const k = key();
        const file = seal(bytes(5), k);
        const decryptor = reader(file, k);
        decryptor.push(file.parts[0]!);
        decryptor.final();
        expect(() => decryptor.push(file.parts[0]!)).toThrow('finished');
        expect(() => decryptor.final()).toThrow('finished');
    });

    it('anything after a refused part, even the right one', () => {
        const k = key();
        const file = seal(bytes(40), k);
        const decryptor = reader(file, k);
        expect(() => decryptor.push(file.parts[1]!)).toThrow();
        expect(() => decryptor.push(file.parts[0]!)).toThrow('finished');
        expect(() => decryptor.final()).toThrow('finished');
    });
});

describe('streamed files: the check that needs no key', () => {
    const file = () => seal(bytes(40), generateRoomKey());

    function check(f: Sealed, parts = f.parts, count = f.parts.length): void {
        const checking = createFileHashCheck(f.header, f.hash, count, CHUNK);
        for (const part of parts) checking.push(part);
        checking.final();
    }

    it('passes the parts the message names', () => {
        expect(() => check(file())).not.toThrow();
    });

    it('refuses an altered part, another order and another file', () => {
        const f = file();
        const altered = [f.parts[0]!, f.parts[1]!.map((b, i) => (i === 0 ? b ^ 1 : b)), f.parts[2]!];
        expect(() => check(f, altered)).toThrow('does not match');
        expect(() => check(f, [f.parts[1]!, f.parts[0]!, f.parts[2]!])).toThrow('does not match');
        expect(() => check(f, file().parts)).toThrow('does not match');
    });

    it('refuses a part too few or too many', () => {
        const f = file();
        expect(() => check(f, f.parts.slice(0, 2))).toThrow('parts are missing');
        expect(() => check(f, [...f.parts, f.parts[0]!])).toThrow('more parts');
    });

    it('refuses a part of a size its place cannot have', () => {
        const f = file();
        const [first, second, last] = [f.parts[0]!, f.parts[1]!, f.parts[2]!];
        const short = first.subarray(0, first.length - 1);
        const long = new Uint8Array(first.length + 1);
        expect(() => check(f, [short, second, last])).toThrow('wrong size');
        expect(() => check(f, [long, second, last])).toThrow('wrong size');
        expect(() => check(f, [first, second, long])).toThrow('wrong size');
        // An empty chunk ends an empty file only.
        expect(() => check(f, [first, second, last.subarray(0, 17)])).toThrow('wrong size');
        expect(() => check(f, [first, second, last.subarray(0, 8)])).toThrow('wrong size');
    });

    it('is finished after a refused part', () => {
        const f = file();
        const checking = createFileHashCheck(f.header, f.hash, f.parts.length, CHUNK);
        expect(() => checking.push(new Uint8Array(1))).toThrow('wrong size');
        expect(() => checking.push(f.parts[0]!)).toThrow('finished');
        expect(() => checking.final()).toThrow('finished');
    });

    it('passes the one part of an empty file', () => {
        expect(() => check(seal(new Uint8Array(0), generateRoomKey()))).not.toThrow();
    });

    it('takes the chunk sizes the decryptor takes', () => {
        const f = file();
        expect(() => createFileHashCheck(f.header, f.hash, 1, FILE_STREAM_CHUNK + 1)).toThrow('chunk size');
    });

    it('takes a streamed file header and at least one part', () => {
        const f = file();
        expect(() => createFileHashCheck('AAAA', f.hash, 1)).toThrow('header');
        expect(() => createFileHashCheck(f.header, f.hash, 0)).toThrow('at least one part');
    });

    it('is finished after final()', () => {
        const f = file();
        const checking = createFileHashCheck(f.header, f.hash, f.parts.length, CHUNK);
        for (const part of f.parts) checking.push(part);
        checking.final();
        expect(() => checking.push(f.parts[0]!)).toThrow('finished');
        expect(() => checking.final()).toThrow('finished');
    });
});
