import { neon } from '@neondatabase/serverless';

export interface StandingPolicy {
  auto_draft_group_events: boolean;
  auto_reply_calendar_availability: boolean;
  ics_calendar_url: string | null;
  quiet_hours_start: number; // e.g. 22 (10 PM)
  quiet_hours_end: number;   // e.g. 9 (9 AM)
  max_budget_usd: number | null;
  dietary_notes: string | null;
  natural_language_rules: string | null;
  updated_at: number;
}

export type StandingPolicyPatch = Partial<Omit<StandingPolicy, 'updated_at'>>;

export const DEFAULT_STANDING_POLICY: StandingPolicy = {
  auto_draft_group_events: true,
  auto_reply_calendar_availability: true,
  ics_calendar_url: null,
  quiet_hours_start: 22,
  quiet_hours_end: 9,
  max_budget_usd: null,
  dietary_notes: null,
  natural_language_rules: null,
  updated_at: 0,
};

export interface BridgePolicyStore {
  readonly driver: 'memory' | 'neon';
  init(): Promise<void>;
  get(): Promise<StandingPolicy>;
  update(patch: StandingPolicyPatch): Promise<StandingPolicy>;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function clampHour(hour: number, fallback: number): number {
  if (!Number.isFinite(hour)) return fallback;
  const rounded = Math.floor(hour);
  if (rounded < 0 || rounded > 23) return ((rounded % 24) + 24) % 24;
  return rounded;
}

function applyPolicyPatch(current: StandingPolicy, patch: StandingPolicyPatch): StandingPolicy {
  return {
    auto_draft_group_events:
      patch.auto_draft_group_events !== undefined
        ? Boolean(patch.auto_draft_group_events)
        : current.auto_draft_group_events,
    auto_reply_calendar_availability:
      patch.auto_reply_calendar_availability !== undefined
        ? Boolean(patch.auto_reply_calendar_availability)
        : current.auto_reply_calendar_availability,
    ics_calendar_url:
      patch.ics_calendar_url !== undefined ? patch.ics_calendar_url : current.ics_calendar_url,
    quiet_hours_start:
      patch.quiet_hours_start !== undefined
        ? clampHour(patch.quiet_hours_start, current.quiet_hours_start)
        : current.quiet_hours_start,
    quiet_hours_end:
      patch.quiet_hours_end !== undefined
        ? clampHour(patch.quiet_hours_end, current.quiet_hours_end)
        : current.quiet_hours_end,
    max_budget_usd:
      patch.max_budget_usd !== undefined ? patch.max_budget_usd : current.max_budget_usd,
    dietary_notes:
      patch.dietary_notes !== undefined ? patch.dietary_notes : current.dietary_notes,
    natural_language_rules:
      patch.natural_language_rules !== undefined
        ? patch.natural_language_rules
        : current.natural_language_rules,
    updated_at: nowSec(),
  };
}

export class MemoryPolicyStore implements BridgePolicyStore {
  public readonly driver = 'memory' as const;
  private policy: StandingPolicy;

  constructor(initial?: Partial<StandingPolicy>) {
    this.policy = { ...DEFAULT_STANDING_POLICY, ...initial };
  }

  async init(): Promise<void> {}

  async get(): Promise<StandingPolicy> {
    return { ...this.policy };
  }

  async update(patch: StandingPolicyPatch): Promise<StandingPolicy> {
    this.policy = applyPolicyPatch(this.policy, patch);
    return { ...this.policy };
  }
}

export class NeonPolicyStore implements BridgePolicyStore {
  public readonly driver = 'neon' as const;
  private sql: ReturnType<typeof neon> | null = null;

  constructor(private readonly databaseUrl: string) {}

  private getSql() {
    if (!this.sql) {
      this.sql = neon(this.databaseUrl);
    }
    return this.sql;
  }

  async init(): Promise<void> {
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_policy (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        auto_draft_group_events INTEGER NOT NULL DEFAULT 1,
        auto_reply_calendar_availability INTEGER NOT NULL DEFAULT 1,
        ics_calendar_url TEXT,
        quiet_hours_start INTEGER NOT NULL DEFAULT 22,
        quiet_hours_end INTEGER NOT NULL DEFAULT 9,
        max_budget_usd DOUBLE PRECISION,
        dietary_notes TEXT,
        natural_language_rules TEXT,
        updated_at BIGINT NOT NULL DEFAULT 0
      )
    `;
  }

  async get(): Promise<StandingPolicy> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_policy WHERE id = 1 LIMIT 1
    `) as Array<Record<string, unknown>>;
    const r = rows[0];
    if (!r) {
      return { ...DEFAULT_STANDING_POLICY };
    }
    return {
      auto_draft_group_events: Number(r.auto_draft_group_events) === 1,
      auto_reply_calendar_availability: Number(r.auto_reply_calendar_availability) === 1,
      ics_calendar_url: r.ics_calendar_url === null ? null : String(r.ics_calendar_url),
      quiet_hours_start: Number(r.quiet_hours_start),
      quiet_hours_end: Number(r.quiet_hours_end),
      max_budget_usd: r.max_budget_usd === null ? null : Number(r.max_budget_usd),
      dietary_notes: r.dietary_notes === null ? null : String(r.dietary_notes),
      natural_language_rules:
        r.natural_language_rules === null ? null : String(r.natural_language_rules),
      updated_at: Number(r.updated_at),
    };
  }

  async update(patch: StandingPolicyPatch): Promise<StandingPolicy> {
    const current = await this.get();
    const next = applyPolicyPatch(current, patch);
    await this.getSql()`
      INSERT INTO bridge_policy (
        id,
        auto_draft_group_events,
        auto_reply_calendar_availability,
        ics_calendar_url,
        quiet_hours_start,
        quiet_hours_end,
        max_budget_usd,
        dietary_notes,
        natural_language_rules,
        updated_at
      ) VALUES (
        1,
        ${next.auto_draft_group_events ? 1 : 0},
        ${next.auto_reply_calendar_availability ? 1 : 0},
        ${next.ics_calendar_url},
        ${next.quiet_hours_start},
        ${next.quiet_hours_end},
        ${next.max_budget_usd},
        ${next.dietary_notes},
        ${next.natural_language_rules},
        ${next.updated_at}
      )
      ON CONFLICT (id) DO UPDATE SET
        auto_draft_group_events = EXCLUDED.auto_draft_group_events,
        auto_reply_calendar_availability = EXCLUDED.auto_reply_calendar_availability,
        ics_calendar_url = EXCLUDED.ics_calendar_url,
        quiet_hours_start = EXCLUDED.quiet_hours_start,
        quiet_hours_end = EXCLUDED.quiet_hours_end,
        max_budget_usd = EXCLUDED.max_budget_usd,
        dietary_notes = EXCLUDED.dietary_notes,
        natural_language_rules = EXCLUDED.natural_language_rules,
        updated_at = EXCLUDED.updated_at
    `;
    return next;
  }
}
