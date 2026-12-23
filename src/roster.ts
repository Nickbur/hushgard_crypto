import _sodium from 'libsodium-wrappers-sumo';
import {
    initCrypto,
    signEd25519,
    textHash,
    verifyEd25519,
    verifyIdentityBinding,
    type PublicIdentity,
} from './index.js';

/**
 * Signed roster (PROTOCOL.md §13): who may receive a chat's room key is decided by an append-only log
 * the chat's own members sign, not by the server's member list. Every change is signed by the
 * person who made it with their identity's Ed25519 key and hash-chained to the previous entry; an app
 * replays the log with the same role rules the server enforces and hands the room key only to people
 * the verified log says are members. A server (or someone who took over an account's e-mail) can no
 * longer write a person into a chat: it can't produce the owner's or an admin's signature.
 */

export type RosterRole = 'owner' | 'admin' | 'moderator' | 'member';
export type RosterChatType = 'dm' | 'group' | 'channel';

export type RosterOp =
    /**
     * The chat is created: its type and first members, signed by the creator (who is the owner). `services`
     * names members that are services (the organization's AI), as for `add`.
     */
    | { op: 'create'; type: RosterChatType; members: { userId: string; role: RosterRole }[]; services?: string[] }
    /**
     * Owner / admin adds people as members. `services` (a subset of `userIds`) marks members that are services,
     * such as the organization's AI: they receive the chat's key but never sign a change or inherit the chat.
     */
    | { op: 'add'; userIds: string[]; services?: string[] }
    /** Owner / admin removes someone (only the owner removes an admin; nobody removes the owner). */
    | { op: 'remove'; userId: string }
    /** A member leaves; a leaving owner hands the chat to the longest-standing admin, else member. */
    | { op: 'leave' }
    /** Owner sets admin / moderator / member; an admin only moves people between moderator and member. */
    | { op: 'role'; userId: string; role: Exclude<RosterRole, 'owner'> }
    /** The owner hands the chat to a member and stays on as an admin. */
    | { op: 'transfer'; userId: string }
    /** Owner / admin opens an invite link whose secret key lives only in the link. */
    | { op: 'invite'; inviteId: string; invitePub: string }
    /** Owner / admin closes an invite link. */
    | { op: 'revoke'; inviteId: string }
    /** Someone joins through an open invite: signed by them and by the link's key. */
    | { op: 'join'; inviteId: string; inviteSig: string }
    /**
     * The next in line takes over from an owner who left the organization. `departed` names the owner and
     * every member ahead of the actor in line who left it too; they leave the roster with this entry.
     */
    | { op: 'succeed'; departed: string[] };

export interface RosterEntry {
    chatId: string;
    seq: number;
    /** Hash of the previous entry (hex); empty for the first one. */
    prev: string;
    actor: string;
    /** publicKeyId of the actor key that signed it. */
    actorKeyId: string;
    /** ISO-8601 time the actor's app wrote it. */
    at: string;
    body: RosterOp;
}

export interface SignedRosterEntry {
    entry: RosterEntry;
    sig: string;
}

/** Canonical JSON: object keys sorted at every level, no whitespace. */
function canonical(value: unknown): string {
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    if (value && typeof value === 'object') {
        const keys = Object.keys(value as Record<string, unknown>)
            .filter((k) => (value as Record<string, unknown>)[k] !== undefined)
            .sort();
        return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`).join(',')}}`;
    }
    return JSON.stringify(value);
}

/** The exact text an entry's actor signs. */
export function rosterEntryText(entry: RosterEntry): string {
    return `hushgard-roster-v2|${canonical(entry)}`;
}

/** Hash of a signed entry (hex): the next entry's `prev`. */
export function rosterEntryHash(signed: SignedRosterEntry): string {
    return textHash(`${rosterEntryText(signed.entry)}|${signed.sig}`);
}

/** Sign an entry as `actor` (the app writes it before asking the server to apply the change). */
export async function signRosterEntry(
    entry: RosterEntry,
    actor: { userId: string; publicKeyId: string; ed25519Priv: string },
): Promise<SignedRosterEntry> {
    await initCrypto();
    if (entry.actor !== actor.userId || entry.actorKeyId !== actor.publicKeyId) {
        throw new Error('the signing identity is not the entry actor');
    }
    return { entry, sig: signEd25519(rosterEntryText(entry), actor.ed25519Priv) };
}

/** The text an invite link's key signs to let one person join through it. */
export function inviteJoinText(chatId: string, inviteId: string, joinerId: string): string {
    return `hushgard-roster-join-v2|${chatId}|${inviteId}|${joinerId}`;
}

const linkSeed = (seed: string): Uint8Array => _sodium.from_base64(seed, _sodium.base64_variants.URLSAFE_NO_PADDING);

/**
 * A new invite link's key. `seed` (base64url, 32 bytes) goes into the link's fragment and nowhere else, so
 * the server never sees it; `invitePub` (base64) goes into the signed `invite` entry.
 */
export async function newInviteLinkKey(): Promise<{ seed: string; invitePub: string }> {
    await initCrypto();
    const seed = _sodium.randombytes_buf(_sodium.crypto_sign_SEEDBYTES);
    const { publicKey } = _sodium.crypto_sign_seed_keypair(seed);
    return {
        seed: _sodium.to_base64(seed, _sodium.base64_variants.URLSAFE_NO_PADDING),
        invitePub: _sodium.to_base64(publicKey, _sodium.base64_variants.ORIGINAL),
    };
}

/** The public key of a link seed (to check a link against the chat's `invite` entry before joining). */
export async function inviteLinkPub(seed: string): Promise<string> {
    await initCrypto();
    return _sodium.to_base64(
        _sodium.crypto_sign_seed_keypair(linkSeed(seed)).publicKey,
        _sodium.base64_variants.ORIGINAL,
    );
}

/** The `join` entry's `inviteSig`: the link's key (from the seed in the link) signs the joiner's id. */
export async function signInviteJoin(
    seed: string,
    chatId: string,
    inviteId: string,
    joinerId: string,
): Promise<string> {
    await initCrypto();
    const { privateKey } = _sodium.crypto_sign_seed_keypair(linkSeed(seed));
    return signEd25519(
        inviteJoinText(chatId, inviteId, joinerId),
        _sodium.to_base64(privateKey, _sodium.base64_variants.ORIGINAL),
    );
}

/** The state a verified log describes. */
export interface RosterState {
    chatId: string;
    type: RosterChatType;
    /** Members in the order they joined, with their roles; `service` marks a service member (the AI). */
    members: RosterMember[];
    /** Open invite links: id -> the link's public key. */
    invites: Map<string, string>;
    /** Hash of the last entry: an app keeps it and refuses a later log that doesn't extend it. */
    head: string;
    seq: number;
}

/** Why a log was refused: at which entry and what was wrong. */
export class RosterError extends Error {
    constructor(
        readonly seq: number,
        message: string,
    ) {
        super(`roster entry ${seq}: ${message}`);
        this.name = 'RosterError';
    }
}

/** Looks up a published identity by its publicKeyId (the caller checks key transparency on it). */
export type RosterKeyLookup = (publicKeyId: string) => PublicIdentity | undefined;

const MANAGERS: RosterRole[] = ['owner', 'admin'];

export interface RosterMember {
    userId: string;
    role: RosterRole;
    service?: true;
}

/** Next in line: the first admin in join order, else the first member; a service member never inherits. */
function heirOf(members: RosterMember[]): RosterMember | undefined {
    const people = members.filter((m) => !m.service);
    return people.find((m) => m.role === 'admin') ?? people[0];
}

/** `services` must name members of this very entry, each once. */
function serviceSet(services: string[] | undefined, members: string[], seq: number): Set<string> {
    const set = new Set(services ?? []);
    if (set.size !== (services ?? []).length || [...set].some((u) => !members.includes(u))) {
        throw new RosterError(seq, 'services must be members of the entry, each once');
    }
    return set;
}

/**
 * What the caller knows about the organization now, to check the departures a `succeed` claims: only
 * for entries from `fromSeq` on (the ones it hasn't verified before). An older `succeed` was checked when
 * it was written; its departed owner may have come back since, and that must not break the log.
 */
export interface RosterOrgCheck {
    members: ReadonlySet<string>;
    fromSeq: number;
}

/**
 * Replay a chat's signed log and return the state it describes, or throw {@link RosterError} at the
 * first entry that is unsigned, mis-chained, signed by a key that isn't its actor's, or not allowed by
 * the actor's role at that point. Without `org`, a `succeed` is checked against the log alone.
 */
export async function replayRoster(
    log: SignedRosterEntry[],
    chatId: string,
    keyOf: RosterKeyLookup,
    org?: RosterOrgCheck,
): Promise<RosterState> {
    await initCrypto();
    if (!log.length) throw new RosterError(0, 'empty log');
    let state: RosterState | null = null;
    let prev = '';
    for (const [i, signed] of log.entries()) {
        const { entry } = signed;
        const seq = i + 1;
        if (entry.chatId !== chatId) throw new RosterError(seq, 'entry of another chat');
        if (entry.seq !== seq) throw new RosterError(seq, 'out of sequence');
        if (entry.prev !== prev) throw new RosterError(seq, 'does not extend the previous entry');
        const key = keyOf(entry.actorKeyId);
        if (!key || key.userId !== entry.actor || !verifyIdentityBinding(key)) {
            throw new RosterError(seq, "signed by a key that isn't the actor's");
        }
        if (!verifyEd25519(signed.sig, rosterEntryText(entry), key.ed25519Pub))
            throw new RosterError(seq, 'bad signature');
        state = apply(state, entry, seq, org && seq >= org.fromSeq ? org.members : undefined);
        prev = rosterEntryHash(signed);
        state.head = prev;
        state.seq = seq;
    }
    return state!;
}

function apply(state: RosterState | null, e: RosterEntry, seq: number, orgMembers?: ReadonlySet<string>): RosterState {
    const body = e.body;
    if (body.op === 'create') {
        if (state) throw new RosterError(seq, 'a chat is created once');
        const owners = body.members.filter((m) => m.role === 'owner');
        if (owners.length !== 1 || owners[0]!.userId !== e.actor)
            throw new RosterError(seq, 'the creator must be the only owner');
        if (new Set(body.members.map((m) => m.userId)).size !== body.members.length)
            throw new RosterError(seq, 'duplicate member');
        if (
            body.type === 'dm' &&
            (body.members.length !== 2 || body.members.some((m) => m.role !== 'owner' && m.role !== 'member'))
        ) {
            throw new RosterError(seq, 'a direct chat is exactly two people');
        }
        const services = serviceSet(
            body.services,
            body.members.map((m) => m.userId),
            seq,
        );
        if (services.has(e.actor) || body.members.some((m) => services.has(m.userId) && m.role !== 'member')) {
            throw new RosterError(seq, 'a service is a plain member');
        }
        return {
            chatId: e.chatId,
            type: body.type,
            members: body.members.map((m) => (services.has(m.userId) ? { ...m, service: true as const } : { ...m })),
            invites: new Map(),
            head: '',
            seq,
        };
    }
    if (!state) throw new RosterError(seq, 'the log must start with create');
    const actor = state.members.find((m) => m.userId === e.actor);
    if (actor?.service) throw new RosterError(seq, 'a service member signs no change');
    const fixedDm = state.type === 'dm';
    const isManager = !!actor && MANAGERS.includes(actor.role);
    const memberOf = (userId: string) => state.members.find((m) => m.userId === userId);
    switch (body.op) {
        case 'add': {
            if (fixedDm) throw new RosterError(seq, 'a direct chat always has its two people');
            if (!isManager) throw new RosterError(seq, 'only an owner or admin adds people');
            const services = serviceSet(body.services, body.userIds, seq);
            for (const userId of body.userIds) {
                if (memberOf(userId)) continue;
                state.members.push(
                    services.has(userId) ? { userId, role: 'member', service: true } : { userId, role: 'member' },
                );
            }
            return state;
        }
        case 'remove': {
            if (fixedDm) throw new RosterError(seq, 'a direct chat always has its two people');
            const target = memberOf(body.userId);
            if (!isManager || !target) throw new RosterError(seq, 'only an owner or admin removes a member');
            if (target.role === 'owner') throw new RosterError(seq, 'the owner cannot be removed');
            if (target.role === 'admin' && actor!.role !== 'owner')
                throw new RosterError(seq, 'only the owner removes an admin');
            state.members = state.members.filter((m) => m.userId !== body.userId);
            return state;
        }
        case 'leave': {
            if (fixedDm) throw new RosterError(seq, 'a direct chat always has its two people');
            if (!actor) throw new RosterError(seq, 'not a member');
            state.members = state.members.filter((m) => m.userId !== e.actor);
            const heir = actor.role === 'owner' ? heirOf(state.members) : undefined;
            if (heir) heir.role = 'owner';
            return state;
        }
        case 'role': {
            if (fixedDm) throw new RosterError(seq, 'a direct chat has no roles');
            const target = memberOf(body.userId);
            if (!actor || !target || target.role === 'owner' || target.service)
                throw new RosterError(seq, 'not a role this actor can change');
            const ownerOnly = body.role === 'admin' || target.role === 'admin';
            if (actor.role !== 'owner' && (ownerOnly || actor.role !== 'admin')) {
                throw new RosterError(seq, 'not a role this actor can change');
            }
            target.role = body.role;
            return state;
        }
        case 'transfer': {
            if (fixedDm) throw new RosterError(seq, 'a direct chat has no owner to transfer');
            const target = memberOf(body.userId);
            if (actor?.role !== 'owner' || !target || target.userId === e.actor || target.service)
                throw new RosterError(seq, 'only the owner transfers, to a member');
            target.role = 'owner';
            actor.role = 'admin';
            return state;
        }
        case 'invite': {
            if (fixedDm) throw new RosterError(seq, 'a direct chat has no invite links');
            if (!isManager) throw new RosterError(seq, 'only an owner or admin opens an invite');
            state.invites.set(body.inviteId, body.invitePub);
            return state;
        }
        case 'revoke': {
            if (!isManager) throw new RosterError(seq, 'only an owner or admin closes an invite');
            state.invites.delete(body.inviteId);
            return state;
        }
        case 'join': {
            const invitePub = state.invites.get(body.inviteId);
            if (
                !invitePub ||
                !verifyEd25519(body.inviteSig, inviteJoinText(e.chatId, body.inviteId, e.actor), invitePub)
            ) {
                throw new RosterError(seq, 'not joined through an open invite');
            }
            if (!actor) state.members.push({ userId: e.actor, role: 'member' });
            return state;
        }
        case 'succeed': {
            const owner = state.members.find((m) => m.role === 'owner');
            const departed = new Set(body.departed);
            if (!owner || !departed.has(owner.userId))
                throw new RosterError(seq, 'the owner must be among the departed');
            if (departed.size !== body.departed.length || body.departed.some((u) => !memberOf(u) || u === e.actor)) {
                throw new RosterError(seq, 'departed must be other members, each once');
            }
            if (orgMembers && body.departed.some((u) => orgMembers.has(u))) {
                throw new RosterError(seq, 'a departed member is still in the organization');
            }
            state.members = state.members.filter((m) => !departed.has(m.userId));
            // Next in line among those who stayed: every member ahead of the actor must be among the departed.
            const heir = heirOf(state.members);
            if (heir?.userId !== e.actor) throw new RosterError(seq, 'not the heir');
            heir.role = 'owner';
            return state;
        }
    }
}

/**
 * Does `later` extend the log an app already verified (whose last entry hashed to `knownHead` at
 * `knownSeq`)? A server that rewrites or truncates a chat's history of changes fails this.
 */
export function extendsKnownHead(later: SignedRosterEntry[], knownSeq: number, knownHead: string): boolean {
    if (knownSeq === 0) return true;
    const at = later[knownSeq - 1];
    return !!at && rosterEntryHash(at) === knownHead;
}
