import { neon } from '@neondatabase/serverless';
import type { CircleProposedSlot } from '@vouch/protocol';

export interface LocalCircleMessage {
  id: string;
  circle_id: string;
  from_agent_id: string;
  from_handle: string;
  action: string;
  text: string;
  data: Record<string, unknown> | null;
  created_at: number;
}

export interface LocalGroupEvent {
  id: string;
  circle_id: string;
  title: string;
  description: string | null;
  location: string | null;
  budget_note: string | null;
  created_by_agent_id: string;
  created_by_handle: string;
  status: 'planning' | 'confirmed' | 'cancelled';
  proposed_slots: CircleProposedSlot[];
  confirmed_slot_id: string | null;
  created_at: number;
  updated_at: number;
}

export interface LocalGroupEventResponse {
  event_id: string;
  agent_id: string;
  handle: string;
  rsvp: 'yes' | 'maybe' | 'no';
  available_slot_ids: string[];
  preferred_slot_id: string | null;
  notes: string | null;
  human_confirmed: boolean;
  updated_at: number;
}

export interface BridgeCircleStore {
  readonly driver: 'memory' | 'neon';
  init(): Promise<void>;
  /** Idempotent on msg.id (C1): duplicate=true when already stored. */
  appendMessage(msg: LocalCircleMessage): Promise<{ duplicate: boolean }>;
  listMessages(circleId: string, limit?: number): Promise<LocalCircleMessage[]>;
  upsertEvent(ev: LocalGroupEvent): Promise<void>;
  getEvent(eventId: string): Promise<LocalGroupEvent | null>;
  listEvents(circleId: string): Promise<LocalGroupEvent[]>;
  updateEventStatus(
    eventId: string,
    status: 'planning' | 'confirmed' | 'cancelled',
    confirmedSlotId: string | null,
    updatedAt: number
  ): Promise<void>;
  upsertResponse(res: LocalGroupEventResponse): Promise<void>;
  listResponses(eventId: string): Promise<LocalGroupEventResponse[]>;
}

export function computeLocalEventConsensus(
  event: LocalGroupEvent,
  responses: LocalGroupEventResponse[],
  activeMemberHandles: string[]
) {
  const respondedHandles = new Set(responses.map((r) => r.handle));
  const missingHandles = activeMemberHandles.filter((h) => !respondedHandles.has(h));
  const totalMembers = Math.max(activeMemberHandles.length, responses.length);

  const slotTally = event.proposed_slots.map((slot) => {
    const availableHandles: string[] = [];
    let preferredCount = 0;
    for (const r of responses) {
      if (r.rsvp === 'no') continue;
      if (r.available_slot_ids.includes(slot.id)) {
        availableHandles.push(r.handle);
      }
      if (r.preferred_slot_id === slot.id) {
        preferredCount += 1;
      }
    }
    return {
      ...slot,
      available_count: availableHandles.length,
      available_handles: availableHandles,
      preferred_count: preferredCount,
      is_unanimous: totalMembers > 0 && availableHandles.length === totalMembers,
    };
  });

  const sorted = [...slotTally].sort(
    (a, b) => b.available_count - a.available_count || b.preferred_count - a.preferred_count
  );
  const bestSlot = sorted[0] && sorted[0].available_count > 0 ? sorted[0] : null;
  const confirmedSlot = event.confirmed_slot_id
    ? slotTally.find((s) => s.id === event.confirmed_slot_id) ?? null
    : null;
  const humanConfirmedCount = responses.filter((r) => r.human_confirmed && r.rsvp !== 'no').length;

  const summary =
    event.status === 'confirmed' && confirmedSlot
      ? `Confirmed for ${confirmedSlot.label} (${confirmedSlot.available_count}/${totalMembers} available)`
      : event.status === 'cancelled'
        ? 'Event cancelled'
        : bestSlot
          ? `${responses.length}/${totalMembers} responded · Best match: ${bestSlot.label} (${bestSlot.available_count}/${totalMembers}${bestSlot.is_unanimous ? ' unanimous!' : ''})${missingHandles.length ? ` · Waiting on ${missingHandles.join(', ')}` : ''}`
          : `Waiting for availability from ${missingHandles.join(', ') || 'group members'}`;

  return {
    ...event,
    hosted_locally_on_bridge: true,
    stored_on_validator: false,
    proposed_slots: slotTally,
    best_slot: bestSlot,
    confirmed_slot: confirmedSlot,
    active_member_count: totalMembers,
    responded_count: responses.length,
    human_confirmed_count: humanConfirmedCount,
    missing_handles: missingHandles,
    summary,
    responses,
  };
}

export class MemoryCircleStore implements BridgeCircleStore {
  public readonly driver = 'memory' as const;
  private readonly messages: LocalCircleMessage[] = [];
  private readonly events = new Map<string, LocalGroupEvent>();
  private readonly responses = new Map<string, Map<string, LocalGroupEventResponse>>();

  async init(): Promise<void> {}

  async appendMessage(msg: LocalCircleMessage): Promise<{ duplicate: boolean }> {
    if (this.messages.some((m) => m.id === msg.id)) return { duplicate: true };
    this.messages.unshift(msg);
    if (this.messages.length > 500) this.messages.length = 500;
    return { duplicate: false };
  }

  async listMessages(circleId: string, limit = 30): Promise<LocalCircleMessage[]> {
    return this.messages.filter((m) => m.circle_id === circleId).slice(0, limit).reverse();
  }

  async upsertEvent(ev: LocalGroupEvent): Promise<void> {
    this.events.set(ev.id, ev);
  }

  async getEvent(eventId: string): Promise<LocalGroupEvent | null> {
    return this.events.get(eventId) ?? null;
  }

  async listEvents(circleId: string): Promise<LocalGroupEvent[]> {
    return Array.from(this.events.values())
      .filter((e) => e.circle_id === circleId)
      .sort((a, b) => b.created_at - a.created_at);
  }

  async updateEventStatus(
    eventId: string,
    status: 'planning' | 'confirmed' | 'cancelled',
    confirmedSlotId: string | null,
    updatedAt: number
  ): Promise<void> {
    const existing = this.events.get(eventId);
    if (!existing) return;
    this.events.set(eventId, { ...existing, status, confirmed_slot_id: confirmedSlotId, updated_at: updatedAt });
  }

  async upsertResponse(res: LocalGroupEventResponse): Promise<void> {
    let byAgent = this.responses.get(res.event_id);
    if (!byAgent) {
      byAgent = new Map();
      this.responses.set(res.event_id, byAgent);
    }
    byAgent.set(res.agent_id, res);
  }

  async listResponses(eventId: string): Promise<LocalGroupEventResponse[]> {
    const byAgent = this.responses.get(eventId);
    if (!byAgent) return [];
    return Array.from(byAgent.values()).sort((a, b) => a.updated_at - b.updated_at);
  }
}

export class NeonCircleStore implements BridgeCircleStore {
  public readonly driver = 'neon' as const;
  private sql: ReturnType<typeof neon> | null = null;

  constructor(private readonly databaseUrl: string) {}

  private getSql() {
    if (!this.sql) this.sql = neon(this.databaseUrl);
    return this.sql;
  }

  async init(): Promise<void> {
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_circle_messages (
        id TEXT PRIMARY KEY,
        circle_id TEXT NOT NULL,
        from_agent_id TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        action TEXT NOT NULL,
        text TEXT NOT NULL,
        data_json TEXT,
        created_at BIGINT NOT NULL
      )
    `;
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_circle_events (
        id TEXT PRIMARY KEY,
        circle_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        location TEXT,
        budget_note TEXT,
        created_by_agent_id TEXT NOT NULL,
        created_by_handle TEXT NOT NULL,
        status TEXT NOT NULL,
        proposed_slots_json TEXT NOT NULL,
        confirmed_slot_id TEXT,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL
      )
    `;
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_circle_event_responses (
        event_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        handle TEXT NOT NULL,
        rsvp TEXT NOT NULL,
        available_slot_ids_json TEXT NOT NULL,
        preferred_slot_id TEXT,
        notes TEXT,
        human_confirmed INTEGER NOT NULL DEFAULT 0,
        updated_at BIGINT NOT NULL,
        PRIMARY KEY (event_id, agent_id)
      )
    `;
  }

  async appendMessage(msg: LocalCircleMessage): Promise<{ duplicate: boolean }> {
    const rows = (await this.getSql()`
      INSERT INTO bridge_circle_messages (id, circle_id, from_agent_id, from_handle, action, text, data_json, created_at)
      VALUES (${msg.id}, ${msg.circle_id}, ${msg.from_agent_id}, ${msg.from_handle}, ${msg.action}, ${msg.text}, ${msg.data ? JSON.stringify(msg.data) : null}, ${msg.created_at})
      ON CONFLICT (id) DO NOTHING
      RETURNING id
    `) as Array<Record<string, unknown>>;
    return { duplicate: rows.length === 0 };
  }

  async listMessages(circleId: string, limit = 30): Promise<LocalCircleMessage[]> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_circle_messages WHERE circle_id = ${circleId} ORDER BY created_at DESC LIMIT ${limit}
    `) as Array<Record<string, unknown>>;
    return rows.reverse().map((r) => ({
      id: String(r.id),
      circle_id: String(r.circle_id),
      from_agent_id: String(r.from_agent_id),
      from_handle: String(r.from_handle),
      action: String(r.action),
      text: String(r.text),
      data: r.data_json ? (JSON.parse(String(r.data_json)) as Record<string, unknown>) : null,
      created_at: Number(r.created_at),
    }));
  }

  async upsertEvent(ev: LocalGroupEvent): Promise<void> {
    await this.getSql()`
      INSERT INTO bridge_circle_events (
        id, circle_id, title, description, location, budget_note,
        created_by_agent_id, created_by_handle, status, proposed_slots_json,
        confirmed_slot_id, created_at, updated_at
      ) VALUES (
        ${ev.id}, ${ev.circle_id}, ${ev.title}, ${ev.description}, ${ev.location}, ${ev.budget_note},
        ${ev.created_by_agent_id}, ${ev.created_by_handle}, ${ev.status}, ${JSON.stringify(ev.proposed_slots)},
        ${ev.confirmed_slot_id}, ${ev.created_at}, ${ev.updated_at}
      )
      ON CONFLICT (id) DO UPDATE SET
        title = EXCLUDED.title,
        description = EXCLUDED.description,
        location = EXCLUDED.location,
        budget_note = EXCLUDED.budget_note,
        status = EXCLUDED.status,
        proposed_slots_json = EXCLUDED.proposed_slots_json,
        confirmed_slot_id = EXCLUDED.confirmed_slot_id,
        updated_at = EXCLUDED.updated_at
    `;
  }

  async getEvent(eventId: string): Promise<LocalGroupEvent | null> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_circle_events WHERE id = ${eventId} LIMIT 1
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) return null;
    return {
      id: String(r.id),
      circle_id: String(r.circle_id),
      title: String(r.title),
      description: r.description === null ? null : String(r.description),
      location: r.location === null ? null : String(r.location),
      budget_note: r.budget_note === null ? null : String(r.budget_note),
      created_by_agent_id: String(r.created_by_agent_id),
      created_by_handle: String(r.created_by_handle),
      status: String(r.status) as LocalGroupEvent['status'],
      proposed_slots: JSON.parse(String(r.proposed_slots_json)) as CircleProposedSlot[],
      confirmed_slot_id: r.confirmed_slot_id === null ? null : String(r.confirmed_slot_id),
      created_at: Number(r.created_at),
      updated_at: Number(r.updated_at),
    };
  }

  async listEvents(circleId: string): Promise<LocalGroupEvent[]> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_circle_events WHERE circle_id = ${circleId} ORDER BY created_at DESC
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      circle_id: String(r.circle_id),
      title: String(r.title),
      description: r.description === null ? null : String(r.description),
      location: r.location === null ? null : String(r.location),
      budget_note: r.budget_note === null ? null : String(r.budget_note),
      created_by_agent_id: String(r.created_by_agent_id),
      created_by_handle: String(r.created_by_handle),
      status: String(r.status) as LocalGroupEvent['status'],
      proposed_slots: JSON.parse(String(r.proposed_slots_json)) as CircleProposedSlot[],
      confirmed_slot_id: r.confirmed_slot_id === null ? null : String(r.confirmed_slot_id),
      created_at: Number(r.created_at),
      updated_at: Number(r.updated_at),
    }));
  }

  async updateEventStatus(
    eventId: string,
    status: 'planning' | 'confirmed' | 'cancelled',
    confirmedSlotId: string | null,
    updatedAt: number
  ): Promise<void> {
    await this.getSql()`
      UPDATE bridge_circle_events
      SET status = ${status}, confirmed_slot_id = ${confirmedSlotId}, updated_at = ${updatedAt}
      WHERE id = ${eventId}
    `;
  }

  async upsertResponse(res: LocalGroupEventResponse): Promise<void> {
    await this.getSql()`
      INSERT INTO bridge_circle_event_responses (
        event_id, agent_id, handle, rsvp, available_slot_ids_json,
        preferred_slot_id, notes, human_confirmed, updated_at
      ) VALUES (
        ${res.event_id}, ${res.agent_id}, ${res.handle}, ${res.rsvp}, ${JSON.stringify(res.available_slot_ids)},
        ${res.preferred_slot_id}, ${res.notes}, ${res.human_confirmed ? 1 : 0}, ${res.updated_at}
      )
      ON CONFLICT (event_id, agent_id) DO UPDATE SET
        handle = EXCLUDED.handle,
        rsvp = EXCLUDED.rsvp,
        available_slot_ids_json = EXCLUDED.available_slot_ids_json,
        preferred_slot_id = EXCLUDED.preferred_slot_id,
        notes = EXCLUDED.notes,
        human_confirmed = EXCLUDED.human_confirmed,
        updated_at = EXCLUDED.updated_at
    `;
  }

  async listResponses(eventId: string): Promise<LocalGroupEventResponse[]> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_circle_event_responses WHERE event_id = ${eventId} ORDER BY updated_at ASC
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      event_id: String(r.event_id),
      agent_id: String(r.agent_id),
      handle: String(r.handle),
      rsvp: String(r.rsvp) as LocalGroupEventResponse['rsvp'],
      available_slot_ids: JSON.parse(String(r.available_slot_ids_json)) as string[],
      preferred_slot_id: r.preferred_slot_id === null ? null : String(r.preferred_slot_id),
      notes: r.notes === null ? null : String(r.notes),
      human_confirmed: Number(r.human_confirmed) === 1,
      updated_at: Number(r.updated_at),
    }));
  }
}
