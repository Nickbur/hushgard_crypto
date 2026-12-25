import { beforeAll, describe, expect, it } from 'vitest';
import {
    generateIdentity,
    initCrypto,
    publicIdentity,
    serviceEndorsementText,
    signServiceEndorsement,
    signServiceRevocation,
    verifyServiceEndorsement,
    verifyServiceRevocation,
    type Identity,
    type ServiceAccount,
    type ServiceEndorsement,
    type ServiceRevocation,
} from './index.js';

const AT = '2026-12-24T10:00:00.000Z';
let admin: Identity;
let bot: Identity;
let service: ServiceAccount;
let endorsement: ServiceEndorsement;

beforeAll(async () => {
    await initCrypto();
    admin = generateIdentity('admin-id');
    bot = generateIdentity('bot-id');
    service = { orgId: 'o1', serviceId: 'bot-id', kind: 'bot', name: 'Deploys', publicIdentity: publicIdentity(bot) };
    endorsement = signServiceEndorsement(admin, service, AT);
});

const accepts = (changed: Partial<ServiceAccount>): boolean =>
    verifyServiceEndorsement(endorsement, { ...service, ...changed }, publicIdentity(admin));

describe('service endorsements', () => {
    it('hold for the service, key and admin they name', () => {
        expect(endorsement).toMatchObject({ by: 'admin-id', k: admin.publicKeyId, issuedAt: AT });
        expect(accepts({})).toBe(true);
    });

    it('are dated when signed unless a time is given', () => {
        const now = signServiceEndorsement(admin, service);
        expect(new Date(now.issuedAt).toISOString()).toBe(now.issuedAt);
        expect(verifyServiceEndorsement(now, service, admin)).toBe(true);
    });

    it('do not carry over to another org, kind or name', () => {
        expect(accepts({ orgId: 'o2' })).toBe(false);
        expect(accepts({ kind: 'bridge' })).toBe(false);
        expect(accepts({ name: 'Payroll' })).toBe(false);
    });

    it('do not carry over to another service id, even one with an identity of its own', () => {
        expect(accepts({ serviceId: 'other-id' })).toBe(false);
        const other = publicIdentity(generateIdentity('other-id'));
        expect(accepts({ serviceId: 'other-id', publicIdentity: other })).toBe(false);
    });

    it('refuse a swapped X-Wing key, alone or under a whole new identity', () => {
        const attacker = generateIdentity('bot-id');
        expect(accepts({ publicIdentity: { ...service.publicIdentity, xwingPub: attacker.xwingPub } })).toBe(false);
        expect(accepts({ publicIdentity: publicIdentity(attacker) })).toBe(false);
    });

    it('refuse a record that was re-dated or names a signer who did not sign', () => {
        const mallory = generateIdentity('mallory-id');
        const check = (e: ServiceEndorsement, by: Identity): boolean =>
            verifyServiceEndorsement(e, service, publicIdentity(by));
        expect(check({ ...endorsement, issuedAt: '2027-01-01T00:00:00.000Z' }, admin)).toBe(false);
        expect(check(endorsement, mallory)).toBe(false);
        expect(check({ ...endorsement, by: 'mallory-id' }, mallory)).toBe(false);
        expect(check({ ...endorsement, by: 'mallory-id', k: mallory.publicKeyId }, mallory)).toBe(false);
        // The admin's id over a key that is not the one named in the record.
        expect(check(endorsement, generateIdentity('admin-id'))).toBe(false);
        expect(check(endorsement, { ...admin, xwingPub: mallory.xwingPub })).toBe(false);
    });

    it('are never signed or accepted over malformed fields', () => {
        const bad: [Partial<ServiceAccount>, string][] = [
            [{ orgId: '' }, 'field'],
            [{ orgId: 'o|1' }, 'field'],
            [{ serviceId: 'bot|id' }, 'field'],
            [{ kind: 'user' as ServiceAccount['kind'] }, 'kind'],
            [{ name: '' }, 'name'],
            [{ serviceId: 'other-id' }, 'identity'],
            [{ publicIdentity: { ...service.publicIdentity, keySig: '' } }, 'identity'],
        ];
        for (const [changed, reason] of bad) {
            expect(() => signServiceEndorsement(admin, { ...service, ...changed }, AT)).toThrow(reason);
            expect(accepts(changed)).toBe(false);
        }
        expect(() => serviceEndorsementText(service, '')).toThrow('field');
        expect(() => serviceEndorsementText(service, 'a|b')).toThrow('field');
    });

    it('take any name, the separator included, without it shifting other fields', () => {
        const odd = { ...service, name: 'a|b|c' };
        expect(serviceEndorsementText(odd, AT).split('|')).toHaveLength(9);
        expect(verifyServiceEndorsement(signServiceEndorsement(admin, odd, AT), odd, admin)).toBe(true);
    });
});

describe('service revocations', () => {
    const revoked = (): { orgId: string; serviceId: string; publicKeyId: string } => ({
        orgId: 'o1',
        serviceId: 'bot-id',
        publicKeyId: bot.publicKeyId,
    });
    let revocation: ServiceRevocation;

    beforeAll(() => {
        revocation = signServiceRevocation(admin, revoked(), AT);
    });

    it('hold for the key they name', () => {
        expect(revocation).toMatchObject({ by: 'admin-id', k: admin.publicKeyId, revokedAt: AT });
        expect(verifyServiceRevocation(revocation, revoked(), publicIdentity(admin))).toBe(true);
    });

    it('are dated when signed unless a time is given', () => {
        const now = signServiceRevocation(admin, revoked());
        expect(new Date(now.revokedAt).toISOString()).toBe(now.revokedAt);
        expect(verifyServiceRevocation(now, revoked(), admin)).toBe(true);
    });

    it('do not reach another key, service or org', () => {
        for (const changed of [
            { publicKeyId: generateIdentity('bot-id').publicKeyId },
            { serviceId: 'other-id' },
            { orgId: 'o2' },
        ]) {
            expect(verifyServiceRevocation(revocation, { ...revoked(), ...changed }, admin)).toBe(false);
        }
    });

    it('refuse another signer, a re-dated record and malformed fields', () => {
        expect(verifyServiceRevocation(revocation, revoked(), generateIdentity('admin-id'))).toBe(false);
        expect(verifyServiceRevocation({ ...revocation, revokedAt: '2027' }, revoked(), admin)).toBe(false);
        expect(verifyServiceRevocation({ ...revocation, revokedAt: '' }, revoked(), admin)).toBe(false);
        expect(() => signServiceRevocation(admin, { ...revoked(), publicKeyId: 'a|b' }, AT)).toThrow('field');
    });

    it('are not endorsements, and an endorsement is not a revocation', () => {
        const asRevocation = { ...endorsement, revokedAt: endorsement.issuedAt };
        expect(verifyServiceRevocation(asRevocation, revoked(), admin)).toBe(false);
        const asEndorsement = { ...revocation, issuedAt: revocation.revokedAt };
        expect(verifyServiceEndorsement(asEndorsement, service, admin)).toBe(false);
    });
});
