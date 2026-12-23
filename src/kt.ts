import { initCrypto, verifyEd25519, verifyIdentityBinding } from './index.js';

/**
 * Key transparency (D3): the pure verification half (byte-level spec: PROTOCOL.md §10). The central
 * directory signs every published identity key with its Ed25519 KT key; these functions check one
 * key's signature and a user's own append-only history. Fetching the KT key and the history, caching
 * and key pinning are the app's job: it passes what it fetched in. Fails CLOSED: KT counts as "off"
 * only when the node explicitly answers `configured: false`.
 */

/** One published identity key as the directory returns it. */
export interface SignedKey {
    userId: string;
    seq?: number;
    publicKeyId: string;
    xwingPub: string;
    ed25519Pub: string;
    keySig: string;
    signature?: string | null;
    issuedAt?: string | null;
}

/** The node's KT status: the directory's KT public key and whether KT is configured. */
export interface KtPublicKey {
    publicKey: string | null;
    configured: boolean;
    /** Set when the node's answer could not be obtained. */
    unknown?: boolean;
}

/** Domain-separation label of the signed binding (versioned). */
export const KT_LABEL = 'hushgard-kt-v2';

/** The exact text the directory signs for a key. */
export function ktBinding(k: SignedKey): string {
    return [
        KT_LABEL,
        k.userId,
        String(k.seq ?? ''),
        k.publicKeyId,
        k.xwingPub,
        k.ed25519Pub,
        k.keySig,
        k.issuedAt ?? '',
    ].join('|');
}

/**
 * Verify a key: its own binding (the Ed25519 key signs the X-Wing key) always, and its KT signature
 * fail-closed. KT status unknown -> false; node explicitly KT-less (`configured: false`) -> the
 * binding decides; KT configured but no directory key, or the key lacks signature / seq / issuedAt
 * -> false; otherwise the directory signature decides too.
 */
export async function verifyKtBinding(k: SignedKey, kt: KtPublicKey): Promise<boolean> {
    if (kt.unknown) return false;
    await initCrypto();
    if (!verifyIdentityBinding(k)) return false;
    if (!kt.configured) return true;
    if (!kt.publicKey || !k.signature || k.seq == null || !k.issuedAt) return false;
    return verifyEd25519(k.signature, ktBinding(k), kt.publicKey);
}

/**
 * Self-consistency check of a user's OWN signed history: a valid append-only chain (seq 1..N, every
 * signature verifies while KT is configured) whose current key is this device's. Returns the problems
 * found (empty = OK). History entries may omit `userId`; the caller's `userId` is bound instead.
 */
export async function checkKtHistory(
    history: Omit<SignedKey, 'userId'>[],
    userId: string,
    expectedPublicKeyId: string,
    kt: KtPublicKey,
): Promise<string[]> {
    const problems: string[] = [];
    if (!history.length) return problems;
    await initCrypto();
    if (kt.unknown) problems.push('kt key unavailable: history signatures not verified');
    let lastSeq = 0;
    for (const h of history) {
        if ((h.seq ?? 0) !== lastSeq + 1) problems.push(`seq gap at ${h.seq}`);
        lastSeq = h.seq ?? lastSeq;
        if (!verifyIdentityBinding({ ...h, userId })) problems.push(`broken key binding at seq ${h.seq}`);
        if (kt.configured && kt.publicKey) {
            if (!h.signature) problems.push(`unsigned entry at seq ${h.seq}`);
            else if (!verifyEd25519(h.signature, ktBinding({ ...h, userId }), kt.publicKey)) {
                problems.push(`bad signature at seq ${h.seq}`);
            }
        }
    }
    const current = history[history.length - 1]!;
    if (current.publicKeyId !== expectedPublicKeyId) {
        problems.push('current published key does not match this device: possible key substitution');
    }
    return problems;
}
