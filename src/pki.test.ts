import 'reflect-metadata'; // @peculiar/x509 -> tsyringe requires this polyfill
import { beforeAll, describe, expect, it } from 'vitest';
import * as x509 from '@peculiar/x509';
import { chainDeviceId, chainSerial, chainUserId, validateCertChain } from './pki.js';

/**
 * Client-side validation of an MLS credential's certificate chain (leaf <- org intermediate <-
 * network root), against REAL certificates minted here with WebCrypto (ECDSA P-256).
 */

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
const DAY = 86_400_000;

interface Minted {
    pem: string;
    keys: CryptoKeyPair;
    subject: string;
}

async function keyPair(): Promise<CryptoKeyPair> {
    return (await crypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
}

async function mint(opts: {
    subject: string;
    issuer: string;
    signingKey: CryptoKey;
    publicKey?: CryptoKey;
    serial?: string;
    notBefore?: Date;
    notAfter?: Date;
}): Promise<Minted> {
    const keys = await keyPair();
    const cert = await x509.X509CertificateGenerator.create({
        serialNumber: opts.serial ?? '01',
        subject: opts.subject,
        issuer: opts.issuer,
        notBefore: opts.notBefore ?? new Date(Date.now() - DAY),
        notAfter: opts.notAfter ?? new Date(Date.now() + DAY),
        signingAlgorithm: ALG,
        publicKey: opts.publicKey ?? keys.publicKey,
        signingKey: opts.signingKey,
    });
    return { pem: cert.toString('pem'), keys, subject: opts.subject };
}

let root: Minted;
let inter: Minted;
let leaf: Minted;
let chain: string;

beforeAll(async () => {
    const rootKeys = await keyPair();
    const rootCert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: '0a',
        name: 'CN=Network Root',
        notBefore: new Date(Date.now() - DAY),
        notAfter: new Date(Date.now() + DAY),
        signingAlgorithm: ALG,
        keys: rootKeys,
    });
    root = { pem: rootCert.toString('pem'), keys: rootKeys, subject: 'CN=Network Root' };
    inter = await mint({
        subject: 'CN=Org Intermediate',
        issuer: 'CN=Network Root',
        signingKey: rootKeys.privateKey,
        serial: '0b',
    });
    leaf = await mint({
        subject: 'CN=user-42, OU=device-7',
        issuer: 'CN=Org Intermediate',
        signingKey: inter.keys.privateKey,
        serial: 'abcdef',
    });
    chain = leaf.pem + '\n' + inter.pem;
});

describe('validateCertChain', () => {
    it('accepts a leaf <- intermediate <- root chain and the expected user id', async () => {
        expect(await validateCertChain(chain, root.pem)).toBe(true);
        expect(await validateCertChain(chain, root.pem, 'user-42')).toBe(true);
    });

    it('rejects a leaf bound to a different central identity', async () => {
        expect(await validateCertChain(chain, root.pem, 'user-43')).toBe(false);
    });

    it('rejects a chain with fewer than two certificates', async () => {
        expect(await validateCertChain(leaf.pem, root.pem)).toBe(false);
        expect(await validateCertChain('', root.pem)).toBe(false);
    });

    it('rejects an expired leaf and one that is not valid yet', async () => {
        const expired = await mint({
            subject: 'CN=user-42',
            issuer: 'CN=Org Intermediate',
            signingKey: inter.keys.privateKey,
            notBefore: new Date(Date.now() - 3 * DAY),
            notAfter: new Date(Date.now() - 2 * DAY),
        });
        const future = await mint({
            subject: 'CN=user-42',
            issuer: 'CN=Org Intermediate',
            signingKey: inter.keys.privateKey,
            notBefore: new Date(Date.now() + 2 * DAY),
            notAfter: new Date(Date.now() + 3 * DAY),
        });
        expect(await validateCertChain(expired.pem + inter.pem, root.pem)).toBe(false);
        expect(await validateCertChain(future.pem + inter.pem, root.pem)).toBe(false);
    });

    it('rejects a chain whose intermediate is expired or not valid yet', async () => {
        const window = async (notBefore: Date, notAfter: Date) => {
            const i = await mint({
                subject: 'CN=Org Intermediate',
                issuer: 'CN=Network Root',
                signingKey: root.keys.privateKey,
                notBefore,
                notAfter,
            });
            const l = await mint({
                subject: 'CN=user-42',
                issuer: 'CN=Org Intermediate',
                signingKey: i.keys.privateKey,
            });
            return l.pem + '\n' + i.pem;
        };
        const expired = await window(new Date(Date.now() - 3 * DAY), new Date(Date.now() - 2 * DAY));
        const future = await window(new Date(Date.now() + 2 * DAY), new Date(Date.now() + 3 * DAY));
        expect(await validateCertChain(expired, root.pem)).toBe(false);
        expect(await validateCertChain(future, root.pem)).toBe(false);
    });

    it('rejects a chain under an expired root', async () => {
        const oldRootKeys = await keyPair();
        const oldRoot = await x509.X509CertificateGenerator.createSelfSigned({
            serialNumber: '0c',
            name: 'CN=Network Root',
            notBefore: new Date(Date.now() - 3 * DAY),
            notAfter: new Date(Date.now() - 2 * DAY),
            signingAlgorithm: ALG,
            keys: oldRootKeys,
        });
        const i = await mint({
            subject: 'CN=Org Intermediate',
            issuer: 'CN=Network Root',
            signingKey: oldRootKeys.privateKey,
        });
        const l = await mint({ subject: 'CN=user-42', issuer: 'CN=Org Intermediate', signingKey: i.keys.privateKey });
        expect(await validateCertChain(l.pem + '\n' + i.pem, oldRoot.toString('pem'))).toBe(false);
    });

    it('matches the expected user id exactly, not as a prefix of the CN', async () => {
        expect(await validateCertChain(chain, root.pem, 'user-4')).toBe(false);
    });

    it('rejects a leaf not signed by the intermediate', async () => {
        const rogue = await keyPair();
        const forged = await mint({
            subject: 'CN=user-42',
            issuer: 'CN=Org Intermediate',
            signingKey: rogue.privateKey,
        });
        expect(await validateCertChain(forged.pem + '\n' + inter.pem, root.pem)).toBe(false);
    });

    it('rejects an intermediate not signed by the trusted root', async () => {
        const otherRoot = await keyPair();
        const otherInter = await mint({
            subject: 'CN=Org Intermediate',
            issuer: 'CN=Network Root',
            signingKey: otherRoot.privateKey,
        });
        const otherLeaf = await mint({
            subject: 'CN=user-42',
            issuer: 'CN=Org Intermediate',
            signingKey: otherInter.keys.privateKey,
        });
        expect(await validateCertChain(otherLeaf.pem + '\n' + otherInter.pem, root.pem)).toBe(false);
    });

    it('rejects an intermediate whose issuer name is not the trusted root (wrong issuer)', async () => {
        const wrongIssuer = await mint({
            subject: 'CN=Org Intermediate',
            issuer: 'CN=Some Other CA',
            signingKey: root.keys.privateKey, // right signature, wrong claimed issuer
        });
        const leafOfWrong = await mint({
            subject: 'CN=user-42',
            issuer: 'CN=Org Intermediate',
            signingKey: wrongIssuer.keys.privateKey,
        });
        expect(await validateCertChain(leafOfWrong.pem + '\n' + wrongIssuer.pem, root.pem)).toBe(false);
    });

    it('returns false (never throws) on garbage input', async () => {
        const garbled = '-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----';
        expect(await validateCertChain(garbled + garbled, root.pem)).toBe(false);
        expect(await validateCertChain(chain, 'not a pem')).toBe(false);
    });
});

describe('chain field extraction', () => {
    it('reads the leaf user id (CN), device id (OU) and serial', () => {
        expect(chainUserId(chain)).toBe('user-42');
        expect(chainDeviceId(chain)).toBe('device-7');
        expect(chainSerial(chain)).toBe('abcdef');
    });

    it('returns null when the chain is empty or the leaf lacks the field', async () => {
        expect(chainUserId('')).toBeNull();
        expect(chainDeviceId('')).toBeNull();
        expect(chainSerial('')).toBeNull();
        const bare = await mint({
            subject: 'O=Acme',
            issuer: 'CN=Org Intermediate',
            signingKey: inter.keys.privateKey,
        });
        expect(chainUserId(bare.pem)).toBeNull();
        expect(chainDeviceId(bare.pem)).toBeNull();
    });

    it('reads parsed subject fields only: no match inside another value, none when a field repeats', async () => {
        const embedded = await mint({
            subject: 'O=xCN=evil, L=xOU=evil',
            issuer: 'CN=Org Intermediate',
            signingKey: inter.keys.privateKey,
        });
        expect(chainUserId(embedded.pem)).toBeNull();
        expect(chainDeviceId(embedded.pem)).toBeNull();
        const twice = await mint({
            subject: 'CN=user-42, CN=user-43',
            issuer: 'CN=Org Intermediate',
            signingKey: inter.keys.privateKey,
        });
        expect(chainUserId(twice.pem)).toBeNull();
        expect(await validateCertChain(twice.pem + '\n' + inter.pem, root.pem, 'user-42')).toBe(false);
    });
});
