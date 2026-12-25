import 'reflect-metadata'; // @peculiar/x509 -> tsyringe requires this polyfill
import * as x509 from '@peculiar/x509';

/**
 * Client-side X.509 chain validation for high_security MLS credentials (PROTOCOL.md §11). A device's
 * credential carries leaf <- organization intermediate <- network root. The intermediate must be the
 * one pinned for the organization the leaf names, so one organization's CA can't vouch in another's
 * name and a second CA for the same organization isn't taken silently.
 */
x509.cryptoProvider.set(crypto);

function parsePemChain(pem: string): x509.X509Certificate[] {
    return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []).map(
        (p) => new x509.X509Certificate(p),
    );
}

/** The single value of a subject field (parsed RDN, not a substring match); null when absent or repeated. */
function subjectField(cert: x509.X509Certificate, field: 'CN' | 'OU' | 'O'): string | null {
    const values = cert.subjectName.getField(field);
    return values.length === 1 ? values[0]! : null;
}

function validAt(cert: x509.X509Certificate, now: Date): boolean {
    return now >= cert.notBefore && now <= cert.notAfter;
}

function sameBytes(a: ArrayBuffer, b: ArrayBuffer): boolean {
    const x = new Uint8Array(a);
    const y = new Uint8Array(b);
    return x.length === y.length && x.every((byte, i) => byte === y[i]);
}

async function signedBy(cert: x509.X509Certificate, issuer: x509.X509Certificate): Promise<boolean> {
    return (
        cert.issuer === issuer.subject &&
        (await cert.verify({ publicKey: await issuer.publicKey.export(), signatureOnly: true }))
    );
}

/** Did the root issue `inter` as this organization's intermediate CA. Validity windows are the caller's. */
async function issuedForOrg(inter: x509.X509Certificate, root: x509.X509Certificate, orgId: string): Promise<boolean> {
    return subjectField(inter, 'CN') === `Hushgard Org ${orgId} Intermediate CA` && (await signedBy(inter, root));
}

/** May this certificate be pinned as the organization's intermediate CA. */
export async function verifyOrgIntermediate(interPem: string, rootPem: string, orgId: string): Promise<boolean> {
    try {
        const inter = new x509.X509Certificate(interPem);
        const root = new x509.X509Certificate(rootPem);
        const now = new Date();
        return validAt(inter, now) && validAt(root, now) && (await issuedForOrg(inter, root, orgId));
    } catch {
        return false;
    }
}

/**
 * The leaf of a chain that was issued for `orgId`: under that organization's pinned intermediate, which the
 * root signed, and itself signed by it and naming the organization. Null otherwise. Validity windows, the
 * leaf's user and its key are the caller's to check.
 */
async function orgLeaf(
    chain: x509.X509Certificate[],
    root: x509.X509Certificate,
    pinned: x509.X509Certificate,
    orgId: string,
): Promise<x509.X509Certificate | null> {
    const [leaf, inter] = chain;
    if (!leaf || !inter) return null;
    if (!sameBytes(inter.rawData, pinned.rawData)) return null;
    if (!(await issuedForOrg(inter, root, orgId))) return null;
    if (!(await signedBy(leaf, inter)) || subjectField(leaf, 'O') !== orgId) return null;
    return leaf;
}

/** Is the certificate's public key exactly this MLS signature key (raw P-256 point, base64). */
async function holdsKey(cert: x509.X509Certificate, sigPub: string): Promise<boolean> {
    try {
        const certKey = await crypto.subtle.exportKey('raw', await cert.publicKey.export());
        return sameBytes(certKey, Uint8Array.from(atob(sigPub), (c) => c.charCodeAt(0)).buffer);
    } catch {
        return false;
    }
}

/** What a chain must say to be accepted for one leaf. */
export interface CertExpectation {
    userId: string;
    orgId: string;
    /** The intermediate CA pinned for that organization, PEM. */
    intermediate: string;
    /**
     * The MLS signature public key of the leaf or KeyPackage that carries the chain (raw P-256 point,
     * base64). The engine treats the chain as opaque bytes, so without this check anyone could carry
     * another person's certificate next to a key of their own.
     */
    sigPub: string;
}

/**
 * Validate a leaf<-intermediate<-root chain for one expected device: signatures and validity up to
 * `rootPem`, the pinned intermediate of the organization the leaf names, the user in the subject CN
 * and the MLS signature key in the certificate. False on anything else, garbage included.
 */
export async function validateCertChain(
    chainPem: string,
    rootPem: string,
    expected: CertExpectation,
): Promise<boolean> {
    try {
        const chain = parsePemChain(chainPem);
        const root = new x509.X509Certificate(rootPem);
        const leaf = await orgLeaf(chain, root, new x509.X509Certificate(expected.intermediate), expected.orgId);
        const now = new Date();
        if (!leaf || ![leaf, chain[1]!, root].every((cert) => validAt(cert, now))) return false;
        if (subjectField(leaf, 'CN') !== expected.userId) return false;
        return await holdsKey(leaf, expected.sigPub);
    } catch {
        return false;
    }
}

/** How far ahead of this device's clock a sender's certificate may start. */
const CLOCK_SKEW_MS = 5 * 60 * 1000;

/** The certificates a sender's chain is held to. */
export interface SenderAnchors {
    /** The network root CA, PEM. */
    root: string;
    /** The intermediate CA pinned for an organization, PEM; null when none can be pinned for it. */
    intermediateOf: (orgId: string) => string | null | Promise<string | null>;
}

/**
 * Why a message can't be shown as its claimed author's, in the order the checks run. Every reason is about
 * what was sent except `clock_or_validity`: the chain passes all else and only a validity window is off,
 * which a wrong clock on this device causes too, so such a message is checked again later.
 */
export type SenderRefusal =
    | 'malformed'
    | 'not_x509'
    | 'no_pinned_intermediate'
    | 'untrusted_chain'
    | 'key_mismatch'
    | 'wrong_author'
    | 'clock_or_validity';

export type SenderCheck = { ok: true } | { ok: false; reason: SenderRefusal };

/** The fields of the engine's `Decoded.sender` this check reads. */
interface MlsSender {
    credential_type: string;
    sig_pub: string;
    cert: string;
}

function parseSender(json: string): MlsSender | null {
    try {
        const sender = JSON.parse(json) as Partial<MlsSender> | null;
        const fields = [sender?.credential_type, sender?.sig_pub, sender?.cert];
        return fields.every((field) => typeof field === 'string') ? (sender as MlsSender) : null;
    } catch {
        return null;
    }
}

/** The certificates of a base64 PEM chain; empty when it can't be read. */
function decodeChain(cert: string): x509.X509Certificate[] {
    try {
        return parsePemChain(atob(cert));
    } catch {
        return [];
    }
}

/**
 * Is a high-security message (or Commit) really from the user the delivery service names as its author
 * (PROTOCOL.md §8). `senderJson` is `Decoded.sender` of the MLS engine. Unlike `validateCertChain`, the
 * leaf's expiry is not held against today: a late message carries the certificate of its own epoch, and
 * MLS membership in that epoch is what bounds it. A failing `intermediateOf` or an unreadable anchor
 * rejects the promise, so trouble on this side is never read as a verdict: a message MLS has opened can't be
 * opened again.
 */
export async function verifyMlsSender(
    senderJson: string,
    claimedAuthorId: string,
    anchors: SenderAnchors,
): Promise<SenderCheck> {
    const refuse = (reason: SenderRefusal): SenderCheck => ({ ok: false, reason });

    const sender = parseSender(senderJson);
    if (!sender) return refuse('malformed');
    if (sender.credential_type !== 'x509') return refuse('not_x509');
    const chain = decodeChain(sender.cert);
    if (chain.length < 2) return refuse('malformed');

    const orgId = subjectField(chain[0]!, 'O');
    if (!orgId) return refuse('untrusted_chain');
    const pinned = await anchors.intermediateOf(orgId);
    if (!pinned) return refuse('no_pinned_intermediate');

    const root = new x509.X509Certificate(anchors.root);
    const intermediate = new x509.X509Certificate(pinned);
    // A certificate that can't be checked is as untrusted as one that fails.
    const leaf = await orgLeaf(chain, root, intermediate, orgId).catch(() => null);
    if (!leaf) return refuse('untrusted_chain');
    if (!(await holdsKey(leaf, sender.sig_pub))) return refuse('key_mismatch');
    if (subjectField(leaf, 'CN') !== claimedAuthorId) return refuse('wrong_author');

    const now = new Date();
    const inTime =
        validAt(intermediate, now) && validAt(root, now) && leaf.notBefore.getTime() <= now.getTime() + CLOCK_SKEW_MS;
    return inTime ? { ok: true } : refuse('clock_or_validity');
}

/** Extract the leaf subject CN (the central userId) from a cert chain. */
export function chainUserId(chainPem: string): string | null {
    const chain = parsePemChain(chainPem);
    return chain.length ? subjectField(chain[0]!, 'CN') : null;
}

/** Extract the leaf subject O (the organization that issued it): whose intermediate to pin. */
export function chainOrgId(chainPem: string): string | null {
    const chain = parsePemChain(chainPem);
    return chain.length ? subjectField(chain[0]!, 'O') : null;
}

/** Extract the leaf subject OU (the device id, H8) from a cert chain, if present. */
export function chainDeviceId(chainPem: string): string | null {
    const chain = parsePemChain(chainPem);
    return chain.length ? subjectField(chain[0]!, 'OU') : null;
}

/** Extract the leaf cert's serial (hex) from a cert chain, for OCSP revocation checks (BK-3). The
 *  central PKI stores this exact hex string, so it can be looked up directly. */
export function chainSerial(chainPem: string): string | null {
    const chain = parsePemChain(chainPem);
    return chain[0]?.serialNumber ?? null;
}
