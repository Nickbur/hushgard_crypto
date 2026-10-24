import init, { MlsClient, p256_ciphersuite, type AddResult, type Decoded } from '@nickbur/hushgard-mls';

/**
 * High-security MLS (RFC 9420) client — a thin typed wrapper over the OpenMLS wasm
 * module (`@nickbur/hushgard-mls`, P-256 / H1–H3). The wasm engine is loaded once; each
 * `MlsClient` holds a group-state provider whose bytes we persist encrypted at rest
 * (like the room-key backups), so high_security state survives restarts.
 *
 * State ownership: JS keeps, per identity, the (name, sigPub) + the exported state
 * blob; on load we `new MlsClient(state)` then `load_identity(name, sigPub)`.
 */
let ready: Promise<void> | null = null;

/** Load the MLS wasm once (idempotent). A failed load is not cached — the next call retries. */
export async function initMls(): Promise<void> {
    if (!ready) {
        ready = init().then(
            () => undefined,
            (error: unknown) => {
                ready = null; // a failed load must not stick — the next call retries
                throw error;
            },
        );
    }
    return ready;
}

/** Create/restore an MLS client from persisted state (or fresh when omitted). */
export async function createMlsClient(state?: Uint8Array): Promise<MlsClient> {
    await initMls();
    return new MlsClient(state ?? undefined);
}

/** Base64 helpers for moving engine bytes over the wire (opaque to the node).
 *  Chunked so large blobs (KeyPackages, Commits) don't hit arg limits. */
export function u8ToB64(u: Uint8Array): string {
    let s = '';
    const chunk = 0x8000;
    for (let i = 0; i < u.length; i += chunk) {
        s += String.fromCharCode(...u.subarray(i, i + chunk));
    }
    return btoa(s);
}

export function b64ToU8(b: string): Uint8Array {
    const s = atob(b);
    const u = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
    return u;
}

export { MlsClient, p256_ciphersuite };
export type { AddResult, Decoded };
