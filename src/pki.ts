import 'reflect-metadata'; // @peculiar/x509 -> tsyringe requires this polyfill
import * as x509 from '@peculiar/x509';

/**
 * Client-side X.509 chain validation for high_security MLS credentials (H5-H7).
 * A peer's MLS credential carries their cert chain (leaf<-org-intermediate<-network
 * root); we verify it against the root fetched from the central PKI, check
 * validity window + the subject binds the expected central identity.
 */
x509.cryptoProvider.set(crypto);

function parsePemChain(pem: string): x509.X509Certificate[] {
    return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []).map(
        (p) => new x509.X509Certificate(p),
    );
}

/** The single value of a subject field (parsed RDN, not a substring match); null when absent or repeated. */
function subjectField(cert: x509.X509Certificate, field: 'CN' | 'OU'): string | null {
    const values = cert.subjectName.getField(field);
    return values.length === 1 ? values[0]! : null;
}

function validAt(cert: x509.X509Certificate, now: Date): boolean {
    return now >= cert.notBefore && now <= cert.notAfter;
}

/**
 * Validate a leaf<-intermediate<-root chain against `rootPem`, the validity window of
 * all three, and (optionally) that the leaf subject CN is exactly `expectedUserId`.
 * Returns true iff the chain is trustworthy.
 */
export async function validateCertChain(chainPem: string, rootPem: string, expectedUserId?: string): Promise<boolean> {
    try {
        const chain = parsePemChain(chainPem);
        if (chain.length < 2) return false;
        const leaf = chain[0]!;
        const inter = chain[1]!;
        const root = new x509.X509Certificate(rootPem);

        const now = new Date();
        if (![leaf, inter, root].every((cert) => validAt(cert, now))) return false;

        const leafOk = await leaf.verify({ publicKey: await inter.publicKey.export(), signatureOnly: true });
        const interOk = await inter.verify({ publicKey: await root.publicKey.export(), signatureOnly: true });
        if (!leafOk || !interOk) return false;

        // The intermediate must be issued by the trusted root.
        if (inter.issuer !== root.subject) return false;

        if (expectedUserId && subjectField(leaf, 'CN') !== expectedUserId) return false;
        return true;
    } catch {
        return false;
    }
}

/** Extract the leaf subject CN (the central userId) from a cert chain. */
export function chainUserId(chainPem: string): string | null {
    const chain = parsePemChain(chainPem);
    return chain.length ? subjectField(chain[0]!, 'CN') : null;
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
