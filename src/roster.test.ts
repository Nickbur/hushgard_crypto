import { beforeAll, describe, expect, it } from 'vitest';
import {
    generateIdentity,
    initCrypto,
    publicIdentity,
    signEd25519,
    type Identity,
    type PublicIdentity,
} from './index.js';
import _sodium from 'libsodium-wrappers-sumo';
import {
    extendsKnownHead,
    inviteJoinText,
    inviteLinkPub,
    newInviteLinkKey,
    signInviteJoin,
    replayRoster,
    RosterError,
    rosterEntryHash,
    rosterEntryText,
    signRosterEntry,
    type RosterOp,
    type RosterOrgCheck,
    type SignedRosterEntry,
} from './roster.js';

/**
 * The signed roster (PROTOCOL.md §13): a log of chat membership changes signed by the people who made
 * them. Replaying it must give the members and roles the server's own rules would give, and refuse
 * anything a server could have written on its own.
 */

let owner: Identity;
let admin: Identity;
let bob: Identity;
let carol: Identity;
let dan: Identity;
let keys: Map<string, PublicIdentity>;
const chatId = 'chat-1';

beforeAll(async () => {
    await initCrypto();
    [owner, admin, bob, carol, dan] = ['owner', 'admin', 'bob', 'carol', 'dan'].map((u) => generateIdentity(u)) as [
        Identity,
        Identity,
        Identity,
        Identity,
        Identity,
    ];
    keys = new Map([owner, admin, bob, carol, dan].map((i) => [i.publicKeyId, publicIdentity(i)]));
});

const keyOf = (id: string) => keys.get(id);

/** Builds a log entry by entry, each signed by its actor and chained to the previous one. */
class Log {
    readonly entries: SignedRosterEntry[] = [];
    constructor(private readonly chat = chatId) {}

    async add(actor: Identity, body: RosterOp): Promise<this> {
        const last = this.entries[this.entries.length - 1];
        const entry = {
            chatId: this.chat,
            seq: this.entries.length + 1,
            prev: last ? rosterEntryHash(last) : '',
            actor: actor.userId,
            actorKeyId: actor.publicKeyId,
            at: '2026-12-22T10:00:00Z',
            body,
        };
        this.entries.push(await signRosterEntry(entry, actor));
        return this;
    }

    replay(org?: RosterOrgCheck) {
        return replayRoster(this.entries, chatId, keyOf, org);
    }
}

async function group(): Promise<Log> {
    return new Log().add(owner, {
        op: 'create',
        type: 'group',
        members: [
            { userId: owner.userId, role: 'owner' },
            { userId: admin.userId, role: 'admin' },
            { userId: bob.userId, role: 'member' },
        ],
    });
}

const roles = async (log: Log, org?: RosterOrgCheck) =>
    Object.fromEntries((await log.replay(org)).members.map((m) => [m.userId, m.role]));

async function refused(log: Log, message: string, org?: RosterOrgCheck) {
    await expect(log.replay(org)).rejects.toThrow(RosterError);
    await expect(log.replay(org)).rejects.toThrow(message);
}

describe('signing and hashing', () => {
    it('signs the canonical text of an entry, keys sorted, and hashes the signed entry', async () => {
        const log = await group();
        const [first] = log.entries;
        expect(rosterEntryText(first!.entry)).toMatch(/^hushgard-roster-v2\|\{"actor":"owner","actorKeyId":/);
        expect(rosterEntryHash(first!)).toMatch(/^[0-9a-f]{64}$/);
    });

    it('refuses to sign for anyone but the entry actor', async () => {
        const entry = {
            chatId,
            seq: 1,
            prev: '',
            actor: owner.userId,
            actorKeyId: owner.publicKeyId,
            at: 'x',
            body: { op: 'leave' } as RosterOp,
        };
        await expect(signRosterEntry(entry, bob)).rejects.toThrow('not the entry actor');
    });
});

describe('replayRoster: creating', () => {
    it('gives the creator ownership and the first members their roles', async () => {
        const state = await (await group()).replay();
        expect(state.type).toBe('group');
        expect(state.members.map((m) => m.userId)).toEqual(['owner', 'admin', 'bob']);
        expect(state.seq).toBe(1);
        expect(state.head).toBe(rosterEntryHash((await group()).entries[0]!));
    });

    it('refuses an empty log, a log not starting with create, a second create and a bad first roster', async () => {
        await expect(replayRoster([], chatId, keyOf)).rejects.toThrow('empty log');
        await refused(await new Log().add(owner, { op: 'leave' }), 'must start with create');
        await refused(await (await group()).add(owner, { op: 'create', type: 'group', members: [] }), 'created once');
        await refused(
            await new Log().add(bob, {
                op: 'create',
                type: 'group',
                members: [{ userId: owner.userId, role: 'owner' }],
            }),
            'only owner',
        );
        await refused(
            await new Log().add(owner, {
                op: 'create',
                type: 'group',
                members: [
                    { userId: owner.userId, role: 'owner' },
                    { userId: bob.userId, role: 'member' },
                    { userId: bob.userId, role: 'member' },
                ],
            }),
            'duplicate member',
        );
    });

    it('keeps a direct chat at exactly two people, with no changes later', async () => {
        const two = [
            { userId: owner.userId, role: 'owner' as const },
            { userId: bob.userId, role: 'member' as const },
        ];
        expect(await roles(await new Log().add(owner, { op: 'create', type: 'dm', members: two }))).toEqual({
            owner: 'owner',
            bob: 'member',
        });
        await refused(
            await new Log().add(owner, {
                op: 'create',
                type: 'dm',
                members: [...two, { userId: carol.userId, role: 'member' }],
            }),
            'exactly two people',
        );
        await refused(
            await new Log().add(owner, {
                op: 'create',
                type: 'dm',
                members: [two[0]!, { userId: bob.userId, role: 'admin' }],
            }),
            'exactly two people',
        );
        const dm = () => new Log().add(owner, { op: 'create', type: 'dm', members: two });
        for (const op of [
            { op: 'add', userIds: [carol.userId] },
            { op: 'remove', userId: bob.userId },
            { op: 'leave' },
            { op: 'role', userId: bob.userId, role: 'admin' },
            { op: 'transfer', userId: bob.userId },
            { op: 'invite', inviteId: 'i1', invitePub: 'x' },
        ] as RosterOp[]) {
            await expect((await (await dm()).add(owner, op)).replay()).rejects.toThrow(RosterError);
        }
    });
});

describe('replayRoster: the chain and the signatures', () => {
    it('refuses an entry of another chat, out of sequence, unchained, or signed by the wrong key', async () => {
        const other = await new Log('chat-2').add(owner, {
            op: 'create',
            type: 'group',
            members: [{ userId: owner.userId, role: 'owner' }],
        });
        await expect(replayRoster(other.entries, chatId, keyOf)).rejects.toThrow('another chat');

        const log = await (await group()).add(owner, { op: 'add', userIds: [carol.userId] });
        const [a, b] = log.entries;
        await expect(replayRoster([a!, { ...b!, entry: { ...b!.entry, seq: 3 } }], chatId, keyOf)).rejects.toThrow(
            'out of sequence',
        );
        await expect(
            replayRoster([a!, { ...b!, entry: { ...b!.entry, prev: 'f'.repeat(64) } }], chatId, keyOf),
        ).rejects.toThrow('does not extend');
        await expect(
            replayRoster([a!, { ...b!, sig: signEd25519('x', owner.ed25519Priv) }], chatId, keyOf),
        ).rejects.toThrow('bad signature');
        await expect(replayRoster(log.entries, chatId, () => undefined)).rejects.toThrow("isn't the actor's");
        await expect(replayRoster(log.entries, chatId, () => publicIdentity(bob))).rejects.toThrow("isn't the actor's");
        const broken = { ...publicIdentity(owner), xwingPub: bob.xwingPub };
        await expect(replayRoster(log.entries, chatId, () => broken)).rejects.toThrow("isn't the actor's");
    });

    it('stops a server that writes someone in with a forged or unsigned entry', async () => {
        const log = await group();
        const forged = {
            entry: {
                chatId,
                seq: 2,
                prev: rosterEntryHash(log.entries[0]!),
                actor: owner.userId,
                actorKeyId: owner.publicKeyId,
                at: 'x',
                body: { op: 'add', userIds: ['mallory'] } as RosterOp,
            },
            sig: signEd25519('anything', dan.ed25519Priv),
        };
        await expect(replayRoster([...log.entries, forged], chatId, keyOf)).rejects.toThrow('bad signature');
    });

    it('tells whether a later log extends the head an app already verified', async () => {
        const log = await group();
        const head = (await log.replay()).head;
        await log.add(owner, { op: 'add', userIds: [carol.userId] });
        expect(extendsKnownHead(log.entries, 1, head)).toBe(true);
        expect(extendsKnownHead(log.entries, 0, '')).toBe(true);
        expect(extendsKnownHead(log.entries, 1, 'f'.repeat(64))).toBe(false);
        expect(extendsKnownHead(log.entries.slice(0, 0), 1, head)).toBe(false);
    });
});

describe('replayRoster: the role rules', () => {
    it('lets an owner or admin add, and no one else', async () => {
        expect(
            await roles(await (await group()).add(admin, { op: 'add', userIds: [carol.userId, bob.userId] })),
        ).toMatchObject({ carol: 'member', bob: 'member' });
        await refused(
            await (await group()).add(bob, { op: 'add', userIds: [carol.userId] }),
            'only an owner or admin adds',
        );
        await refused(
            await (await group()).add(dan, { op: 'add', userIds: [carol.userId] }),
            'only an owner or admin adds',
        );
    });

    it('lets managers remove members, only the owner remove an admin, nobody remove the owner', async () => {
        expect(await roles(await (await group()).add(admin, { op: 'remove', userId: bob.userId }))).not.toHaveProperty(
            'bob',
        );
        expect(
            await roles(await (await group()).add(owner, { op: 'remove', userId: admin.userId })),
        ).not.toHaveProperty('admin');
        await refused(
            await (await group()).add(admin, { op: 'remove', userId: owner.userId }),
            'owner cannot be removed',
        );
        const twoAdmins = await (
            await (await group()).add(owner, { op: 'add', userIds: [carol.userId] })
        ).add(owner, { op: 'role', userId: carol.userId, role: 'admin' });
        await refused(
            await twoAdmins.add(admin, { op: 'remove', userId: carol.userId }),
            'only the owner removes an admin',
        );
        await refused(
            await (await group()).add(bob, { op: 'remove', userId: admin.userId }),
            'only an owner or admin removes',
        );
        await refused(
            await (await group()).add(owner, { op: 'remove', userId: carol.userId }),
            'only an owner or admin removes',
        );
    });

    it("lets anyone leave and hands a leaving owner's chat to the first admin, else the first member", async () => {
        expect(await roles(await (await group()).add(bob, { op: 'leave' }))).toEqual({
            owner: 'owner',
            admin: 'admin',
        });
        expect(await roles(await (await group()).add(owner, { op: 'leave' }))).toEqual({
            admin: 'owner',
            bob: 'member',
        });
        const noAdmin = await (
            await (await group()).add(owner, { op: 'role', userId: admin.userId, role: 'member' })
        ).add(owner, { op: 'leave' });
        expect(await roles(noAdmin)).toEqual({ admin: 'owner', bob: 'member' });
        const alone = await new Log().add(owner, {
            op: 'create',
            type: 'channel',
            members: [{ userId: owner.userId, role: 'owner' }],
        });
        expect((await (await alone.add(owner, { op: 'leave' })).replay()).members).toEqual([]);
        await refused(await (await group()).add(dan, { op: 'leave' }), 'not a member');
    });

    it('lets the owner set any role and an admin only move between moderator and member', async () => {
        expect(
            await roles(await (await group()).add(owner, { op: 'role', userId: bob.userId, role: 'admin' })),
        ).toMatchObject({ bob: 'admin' });
        expect(
            await roles(await (await group()).add(admin, { op: 'role', userId: bob.userId, role: 'moderator' })),
        ).toMatchObject({ bob: 'moderator' });
        await refused(
            await (await group()).add(admin, { op: 'role', userId: bob.userId, role: 'admin' }),
            'not a role this actor can change',
        );
        await refused(
            await (await group()).add(owner, { op: 'role', userId: owner.userId, role: 'member' }),
            'not a role this actor can change',
        );
        await refused(
            await (await group()).add(bob, { op: 'role', userId: admin.userId, role: 'member' }),
            'not a role this actor can change',
        );
        await refused(
            await (await group()).add(owner, { op: 'role', userId: dan.userId, role: 'member' }),
            'not a role this actor can change',
        );
    });

    it('lets the owner transfer to a member, staying on as an admin', async () => {
        expect(await roles(await (await group()).add(owner, { op: 'transfer', userId: bob.userId }))).toMatchObject({
            owner: 'admin',
            bob: 'owner',
        });
        await refused(
            await (await group()).add(admin, { op: 'transfer', userId: bob.userId }),
            'only the owner transfers',
        );
        await refused(
            await (await group()).add(owner, { op: 'transfer', userId: owner.userId }),
            'only the owner transfers',
        );
        await refused(
            await (await group()).add(owner, { op: 'transfer', userId: dan.userId }),
            'only the owner transfers',
        );
    });
});

describe('replayRoster: invite links', () => {
    async function withInvite() {
        const link = _sodium.crypto_sign_keypair();
        const pub = _sodium.to_base64(link.publicKey, _sodium.base64_variants.ORIGINAL);
        const log = await (await group()).add(admin, { op: 'invite', inviteId: 'i1', invitePub: pub });
        const proof = (joiner: string, inviteId = 'i1') =>
            _sodium.to_base64(
                _sodium.crypto_sign_detached(
                    _sodium.from_string(inviteJoinText(chatId, inviteId, joiner)),
                    link.privateKey,
                ),
                _sodium.base64_variants.ORIGINAL,
            );
        return { log, proof };
    }

    it('admits someone who signs with the link key, and only through an open link', async () => {
        const { log, proof } = await withInvite();
        expect(
            await roles(await log.add(carol, { op: 'join', inviteId: 'i1', inviteSig: proof(carol.userId) })),
        ).toMatchObject({ carol: 'member' });
        expect((await log.replay()).invites.has('i1')).toBe(true);
        expect(
            await roles(await log.add(bob, { op: 'join', inviteId: 'i1', inviteSig: proof(bob.userId) })),
        ).toMatchObject({ bob: 'member' });
    });

    it("refuses a join without the link's key, for someone else, through a closed or unknown link", async () => {
        const a = await withInvite();
        await refused(
            await a.log.add(carol, { op: 'join', inviteId: 'i1', inviteSig: signEd25519('x', carol.ed25519Priv) }),
            'not joined through an open invite',
        );
        const b = await withInvite();
        await refused(
            await b.log.add(carol, { op: 'join', inviteId: 'i1', inviteSig: b.proof(dan.userId) }),
            'not joined through an open invite',
        );
        const c = await withInvite();
        await refused(
            await (
                await c.log.add(owner, { op: 'revoke', inviteId: 'i1' })
            ).add(carol, { op: 'join', inviteId: 'i1', inviteSig: c.proof(carol.userId) }),
            'not joined through an open invite',
        );
        const d = await withInvite();
        await refused(
            await d.log.add(carol, { op: 'join', inviteId: 'i2', inviteSig: d.proof(carol.userId, 'i2') }),
            'not joined through an open invite',
        );
    });

    it('lets only managers open or close links', async () => {
        await refused(
            await (await group()).add(bob, { op: 'invite', inviteId: 'i1', invitePub: 'x' }),
            'only an owner or admin opens',
        );
        await refused(
            await (await group()).add(bob, { op: 'revoke', inviteId: 'i1' }),
            'only an owner or admin closes',
        );
    });
});

describe('replayRoster: service members (the AI)', () => {
    const ai = () => dan;

    it('adds a service as a plain member that never inherits, signs, takes a role or the chat', async () => {
        const log = await (
            await group()
        ).add(admin, { op: 'add', userIds: [ai().userId, carol.userId], services: [ai().userId] });
        const state = await log.replay();
        expect(state.members.find((m) => m.userId === ai().userId)).toEqual({
            userId: ai().userId,
            role: 'member',
            service: true,
        });
        await refused(await log.add(ai(), { op: 'add', userIds: [bob.userId] }), 'a service member signs no change');
        await refused(
            await (
                await (await group()).add(admin, { op: 'add', userIds: [ai().userId], services: [ai().userId] })
            ).add(owner, { op: 'role', userId: ai().userId, role: 'admin' }),
            'not a role this actor can change',
        );
        await refused(
            await (
                await (await group()).add(admin, { op: 'add', userIds: [ai().userId], services: [ai().userId] })
            ).add(owner, { op: 'transfer', userId: ai().userId }),
            'only the owner transfers',
        );
    });

    it('passes a leaving owner over the service, and counts it out of the line for succeed', async () => {
        const onlyAi = await new Log().add(owner, {
            op: 'create',
            type: 'group',
            members: [
                { userId: owner.userId, role: 'owner' },
                { userId: ai().userId, role: 'member' },
                { userId: bob.userId, role: 'member' },
            ],
            services: [ai().userId],
        });
        expect(await roles(await onlyAi.add(owner, { op: 'leave' }))).toEqual({ dan: 'member', bob: 'owner' });
    });

    it('refuses services outside the entry, twice, the creator, or with a role', async () => {
        await refused(
            await (await group()).add(admin, { op: 'add', userIds: [carol.userId], services: [dan.userId] }),
            'services must be members',
        );
        await refused(
            await (
                await group()
            ).add(admin, { op: 'add', userIds: [carol.userId], services: [carol.userId, carol.userId] }),
            'services must be members',
        );
        const create = (members: { userId: string; role: 'owner' | 'admin' | 'member' }[], services: string[]) =>
            new Log().add(owner, { op: 'create', type: 'group', members, services });
        await refused(
            await create([{ userId: owner.userId, role: 'owner' }], [owner.userId]),
            'a service is a plain member',
        );
        await refused(
            await create(
                [
                    { userId: owner.userId, role: 'owner' },
                    { userId: dan.userId, role: 'admin' },
                ],
                [dan.userId],
            ),
            'a service is a plain member',
        );
    });
});

describe('invite link keys', () => {
    it('keeps the seed for the link and signs a join the replay accepts', async () => {
        const link = await newInviteLinkKey();
        expect(link.seed).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(await inviteLinkPub(link.seed)).toBe(link.invitePub);
        const log = await (await group()).add(admin, { op: 'invite', inviteId: 'i9', invitePub: link.invitePub });
        await log.add(carol, {
            op: 'join',
            inviteId: 'i9',
            inviteSig: await signInviteJoin(link.seed, chatId, 'i9', carol.userId),
        });
        expect(await roles(log)).toMatchObject({ carol: 'member' });
        const other = await newInviteLinkKey();
        expect(await inviteLinkPub(other.seed)).not.toBe(link.invitePub);
    });
});

describe('replayRoster: an owner who left the organization', () => {
    const now = (...members: Identity[]): RosterOrgCheck => ({
        members: new Set(members.map((m) => m.userId)),
        fromSeq: 1,
    });

    it('lets the next in line take over, the departed owner leaving the roster', async () => {
        const log = await (await group()).add(admin, { op: 'succeed', departed: [owner.userId] });
        expect(await roles(log, now(admin, bob))).toEqual({ admin: 'owner', bob: 'member' });
    });

    it('skips members ahead in line who left the organization too, when the entry names them', async () => {
        const log = await (await group()).add(bob, { op: 'succeed', departed: [owner.userId, admin.userId] });
        expect(await roles(log, now(bob))).toEqual({ bob: 'owner' });
        await refused(
            await (await group()).add(bob, { op: 'succeed', departed: [owner.userId] }),
            'not the heir',
            now(bob),
        );
    });

    it('checks the departures against the organization only for entries it is told to check', async () => {
        const log = await (await group()).add(admin, { op: 'succeed', departed: [owner.userId] });
        await refused(log, 'still in the organization', now(owner, admin, bob));
        // An old takeover whose owner came back later still replays: it was checked when it was written.
        expect(await roles(log, { members: new Set([owner.userId, admin.userId]), fromSeq: 3 })).toEqual({
            admin: 'owner',
            bob: 'member',
        });
        expect(await roles(log)).toEqual({ admin: 'owner', bob: 'member' });
    });

    it('refuses a takeover that leaves out the owner or names anyone twice, the actor, or a non-member', async () => {
        await refused(
            await (await group()).add(admin, { op: 'succeed', departed: [bob.userId] }),
            'owner must be among the departed',
        );
        for (const departed of [
            [owner.userId, owner.userId],
            [owner.userId, admin.userId],
            [owner.userId, dan.userId],
        ]) {
            await refused(
                await (await group()).add(admin, { op: 'succeed', departed }),
                'departed must be other members',
            );
        }
    });
});
