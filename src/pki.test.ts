import 'reflect-metadata'; // @peculiar/x509 -> tsyringe requires this polyfill
import { beforeAll, describe, expect, it } from 'vitest';
import * as x509 from '@peculiar/x509';
import {
    chainDeviceId,
    chainOrgId,
    chainSerial,
    chainUserId,
    validateCertChain,
    verifyOrgIntermediate,
    type CertExpectation,
} from './pki.js';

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

const ORG = 'org-1';
const INTER_NAME = `CN=Hushgard Org ${ORG} Intermediate CA`;
const LEAF_NAME = `CN=user-42, OU=device-7, O=${ORG}`;

let root: Minted;
let inter: Minted;
let leaf: Minted;
let chain: string;

/** The leaf's public key the way the MLS engine reports a signature key: the raw point, base64. */
async function sigPubOf(minted: Minted): Promise<string> {
    return Buffer.from(await crypto.subtle.exportKey('raw', minted.keys.publicKey)).toString('base64');
}

async function expectation(over: Partial<CertExpectation> = {}): Promise<CertExpectation> {
    return { userId: 'user-42', orgId: ORG, intermediate: inter.pem, sigPub: await sigPubOf(leaf), ...over };
}

async function mintInter(over: Partial<Parameters<typeof mint>[0]> = {}): Promise<Minted> {
    return mint({ subject: INTER_NAME, issuer: 'CN=Network Root', signingKey: root.keys.privateKey, ...over });
}

async function mintLeaf(issuer: Minted, over: Partial<Parameters<typeof mint>[0]> = {}): Promise<Minted> {
    return mint({ subject: LEAF_NAME, issuer: issuer.subject, signingKey: issuer.keys.privateKey, ...over });
}

/** Validates a chain of one leaf and its intermediate, pinned as that intermediate, against `rootPem`. */
async function validates(l: Minted, i: Minted, rootPem = root.pem, over: Partial<CertExpectation> = {}) {
    return validateCertChain(
        `${l.pem}\n${i.pem}`,
        rootPem,
        await expectation({ intermediate: i.pem, sigPub: await sigPubOf(l), ...over }),
    );
}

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
    inter = await mintInter({ serial: '0b' });
    leaf = await mintLeaf(inter, { serial: 'abcdef' });
    chain = leaf.pem + '\n' + inter.pem;
});

describe('validateCertChain', () => {
    it('accepts a leaf <- pinned intermediate <- root chain for the expected user and key', async () => {
        expect(await validateCertChain(chain, root.pem, await expectation())).toBe(true);
    });

    it('rejects a leaf bound to a different central identity, and matches the id exactly', async () => {
        for (const userId of ['user-43', 'user-4']) {
            expect(await validateCertChain(chain, root.pem, await expectation({ userId }))).toBe(false);
        }
    });

    it('rejects a certificate carried next to another signature key', async () => {
        const other = await mintLeaf(inter);
        for (const sigPub of [await sigPubOf(other), '', 'not base64!']) {
            expect(await validateCertChain(chain, root.pem, await expectation({ sigPub }))).toBe(false);
        }
    });

    it('rejects a second intermediate of the same organization: only the pinned one counts', async () => {
        const second = await mintInter();
        const l = await mintLeaf(second);
        expect(await validates(l, second)).toBe(true);
        expect(await validates(l, second, root.pem, { intermediate: inter.pem })).toBe(false);
    });

    it("rejects one organization's intermediate vouching in another organization's name", async () => {
        const other = await mintInter({ subject: 'CN=Hushgard Org org-2 Intermediate CA' });
        const claimsOrg1 = await mintLeaf(other);
        expect(await validates(claimsOrg1, other)).toBe(false);
        // Pinned as org-2's, it still can't issue a leaf that names org-1, and the other way round.
        expect(await validates(claimsOrg1, other, root.pem, { orgId: 'org-2' })).toBe(false);
        const claimsOrg2 = await mintLeaf(inter, { subject: 'CN=user-42, O=org-2' });
        expect(await validates(claimsOrg2, inter)).toBe(false);
        expect(await validates(claimsOrg2, inter, root.pem, { orgId: 'org-2' })).toBe(false);
    });

    it('rejects a leaf that names no organization', async () => {
        const old = await mintLeaf(inter, { subject: 'CN=user-42, OU=device-7' });
        expect(await validates(old, inter)).toBe(false);
    });

    it('rejects a chain with fewer than two certificates', async () => {
        expect(await validateCertChain(leaf.pem, root.pem, await expectation())).toBe(false);
        expect(await validateCertChain('', root.pem, await expectation())).toBe(false);
    });

    it('rejects an expired leaf and one that is not valid yet', async () => {
        const expired = await mintLeaf(inter, {
            notBefore: new Date(Date.now() - 3 * DAY),
            notAfter: new Date(Date.now() - 2 * DAY),
        });
        const future = await mintLeaf(inter, {
            notBefore: new Date(Date.now() + 2 * DAY),
            notAfter: new Date(Date.now() + 3 * DAY),
        });
        expect(await validates(expired, inter)).toBe(false);
        expect(await validates(future, inter)).toBe(false);
    });

    it('rejects a chain whose intermediate is expired or not valid yet', async () => {
        for (const [from, to] of [
            [-3, -2],
            [2, 3],
        ]) {
            const i = await mintInter({
                notBefore: new Date(Date.now() + from! * DAY),
                notAfter: new Date(Date.now() + to! * DAY),
            });
            expect(await validates(await mintLeaf(i), i)).toBe(false);
        }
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
        const i = await mintInter({ signingKey: oldRootKeys.privateKey });
        expect(await validates(await mintLeaf(i), i, oldRoot.toString('pem'))).toBe(false);
    });

    it('rejects a leaf not signed by the intermediate, or naming another issuer', async () => {
        const rogue = await keyPair();
        const forged = await mintLeaf(inter, { signingKey: rogue.privateKey });
        expect(await validates(forged, inter)).toBe(false);
        const misnamed = await mintLeaf(inter, { issuer: 'CN=Some Other CA' });
        expect(await validates(misnamed, inter)).toBe(false);
    });

    it('rejects an intermediate not signed by the trusted root', async () => {
        const otherRoot = await keyPair();
        const otherInter = await mintInter({ signingKey: otherRoot.privateKey });
        expect(await validates(await mintLeaf(otherInter), otherInter)).toBe(false);
    });

    it('rejects an intermediate whose issuer name is not the trusted root (wrong issuer)', async () => {
        // Right signature, wrong claimed issuer.
        const wrongIssuer = await mintInter({ issuer: 'CN=Some Other CA' });
        expect(await validates(await mintLeaf(wrongIssuer), wrongIssuer)).toBe(false);
    });

    it('returns false (never throws) on garbage input', async () => {
        const garbled = '-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----';
        expect(await validateCertChain(garbled + garbled, root.pem, await expectation())).toBe(false);
        expect(await validateCertChain(chain, 'not a pem', await expectation())).toBe(false);
        const unpinned = await expectation({ intermediate: 'not a pem' });
        expect(await validateCertChain(chain, root.pem, unpinned)).toBe(false);
    });
});

describe('verifyOrgIntermediate', () => {
    it("accepts the root's intermediate for the organization it names, and no other", async () => {
        expect(await verifyOrgIntermediate(inter.pem, root.pem, ORG)).toBe(true);
        expect(await verifyOrgIntermediate(inter.pem, root.pem, 'org-2')).toBe(false);
        const rogue = await mintInter({ signingKey: (await keyPair()).privateKey });
        expect(await verifyOrgIntermediate(rogue.pem, root.pem, ORG)).toBe(false);
        expect(await verifyOrgIntermediate('not a pem', root.pem, ORG)).toBe(false);
    });
});

describe('chain field extraction', () => {
    it('reads the leaf user id (CN), organization (O), device id (OU) and serial', () => {
        expect(chainUserId(chain)).toBe('user-42');
        expect(chainOrgId(chain)).toBe(ORG);
        expect(chainDeviceId(chain)).toBe('device-7');
        expect(chainSerial(chain)).toBe('abcdef');
    });

    it('returns null when the chain is empty or the leaf lacks the field', async () => {
        expect(chainUserId('')).toBeNull();
        expect(chainOrgId('')).toBeNull();
        expect(chainDeviceId('')).toBeNull();
        expect(chainSerial('')).toBeNull();
        const bare = await mintLeaf(inter, { subject: 'L=Acme' });
        expect(chainUserId(bare.pem)).toBeNull();
        expect(chainOrgId(bare.pem)).toBeNull();
        expect(chainDeviceId(bare.pem)).toBeNull();
    });

    it('reads parsed subject fields only: no match inside another value, none when a field repeats', async () => {
        const embedded = await mintLeaf(inter, { subject: 'L=xCN=evil, ST=xOU=evil' });
        expect(chainUserId(embedded.pem)).toBeNull();
        expect(chainDeviceId(embedded.pem)).toBeNull();
        const twice = await mintLeaf(inter, { subject: `CN=user-42, CN=user-43, O=${ORG}` });
        expect(chainUserId(twice.pem)).toBeNull();
        expect(await validates(twice, inter)).toBe(false);
        const twoOrgs = await mintLeaf(inter, { subject: `CN=user-42, O=${ORG}, O=org-2` });
        expect(chainOrgId(twoOrgs.pem)).toBeNull();
        expect(await validates(twoOrgs, inter)).toBe(false);
    });
});
