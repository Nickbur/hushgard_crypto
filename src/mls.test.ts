import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The MLS wasm wrapper: the engine loads once (and a failed load can be retried), a client is built
 * from persisted state or fresh, and engine bytes move over the wire as base64.
 */

const h = vi.hoisted(() => {
    class FakeMlsClient {
        static made: FakeMlsClient[] = [];
        constructor(public state?: Uint8Array) {
            FakeMlsClient.made.push(this);
        }
    }
    return { init: vi.fn(async () => ({})), FakeMlsClient, ciphersuite: vi.fn() };
});

vi.mock('@nickbur/hushgard-mls', () => ({ default: h.init, MlsClient: h.FakeMlsClient, ciphersuite: h.ciphersuite }));

async function freshModule() {
    vi.resetModules();
    return import('./mls.js');
}

beforeEach(() => {
    h.FakeMlsClient.made.length = 0;
});

describe('initMls', () => {
    it('loads the wasm engine once however often it is asked', async () => {
        const mls = await freshModule();
        await Promise.all([mls.initMls(), mls.initMls()]);
        await mls.initMls();
        expect(h.init).toHaveBeenCalledTimes(1);
    });

    it('retries the wasm load after a failed init', async () => {
        h.init.mockClear();
        h.init.mockRejectedValueOnce(new Error('wasm fetch failed'));
        const mls = await freshModule();
        await expect(mls.initMls()).rejects.toThrow('wasm fetch failed');
        await expect(mls.initMls()).resolves.toBeUndefined();
        expect(h.init).toHaveBeenCalledTimes(2);
        await mls.initMls();
        expect(h.init).toHaveBeenCalledTimes(2);
    });
});

describe('createMlsClient', () => {
    it('restores a client from persisted state', async () => {
        const mls = await freshModule();
        const state = new Uint8Array([1, 2, 3]);
        const client = await mls.createMlsClient(state);
        expect(h.FakeMlsClient.made).toEqual([client]);
        expect((client as unknown as { state?: Uint8Array }).state).toBe(state);
    });

    it('starts a fresh client when there is no state', async () => {
        const mls = await freshModule();
        const client = await mls.createMlsClient();
        expect((client as unknown as { state?: Uint8Array }).state).toBeUndefined();
    });

    it('re-exports the engine types and ciphersuite', async () => {
        const mls = await freshModule();
        expect(mls.MlsClient).toBe(h.FakeMlsClient);
        expect(mls.ciphersuite).toBe(h.ciphersuite);
    });
});

describe('base64 helpers', () => {
    it('round-trips arbitrary bytes, including blobs larger than one chunk', async () => {
        const { u8ToB64, b64ToU8 } = await freshModule();
        const big = new Uint8Array(0x8000 * 2 + 17).map((_, i) => (i * 7) % 256);
        expect(Array.from(b64ToU8(u8ToB64(big)))).toEqual(Array.from(big));
        expect(u8ToB64(new Uint8Array([104, 105]))).toBe('aGk=');
        expect(b64ToU8('')).toEqual(new Uint8Array());
    });
});
