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

/** Is `inter` an intermediate the root issued for this organization, both inside their validity window. */
async function isOrgIntermediate(
    inter: x509.X509Certificate,
    root: x509.X509Certificate,
    orgId: string,
    now: Date,
): Promise<boolean> {
    return (
        validAt(inter, now) &&
        validAt(root, now) &&
        subjectField(inter, 'CN') === `Hushgard Org ${orgId} Intermediate CA` &&
        (await signedBy(inter, root))
    );
}

/** May this certificate be pinned as the organization's intermediate CA. */
export async function verifyOrgIntermediate(interPem: string, rootPem: string, orgId: string): Promise<boolean> {
    try {
        return await isOrgIntermediate(
            new x509.X509Certificate(interPem),
            new x509.X509Certificate(rootPem),
            orgId,
            new Date(),
        );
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
        if (chain.length < 2) return false;
        const leaf = chain[0]!;
        const inter = chain[1]!;
        const root = new x509.X509Certificate(rootPem);
        const now = new Date();

        if (!sameBytes(inter.rawData, new x509.X509Certificate(expected.intermediate).rawData)) return false;
        if (!(await isOrgIntermediate(inter, root, expected.orgId, now))) return false;
        if (!validAt(leaf, now) || !(await signedBy(leaf, inter))) return false;
        if (subjectField(leaf, 'CN') !== expected.userId || subjectField(leaf, 'O') !== expected.orgId) return false;

        const certKey = await crypto.subtle.exportKey('raw', await leaf.publicKey.export());
        return sameBytes(certKey, Uint8Array.from(atob(expected.sigPub), (c) => c.charCodeAt(0)).buffer);
    } catch {
        return false;
    }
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
