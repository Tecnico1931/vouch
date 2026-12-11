import { neon } from '@neondatabase/serverless';

export interface TrustedRecommendation {
  id: string;
  name: string;
  category: string; // e.g. restaurant, hotel, doctor, contractor, book, product
  city: string | null;
  notes: string;
  rating: number | null; // 1..5
  url: string | null;
  tags: string[];
  visibility: 'friends' | 'circles';
  created_at: number;
}

export interface RecsSearchQuery {
  category?: string;
  city?: string;
  q?: string;
  limit?: number;
}

export interface BridgeRecsStore {
  readonly driver: 'memory' | 'neon';
  init(): Promise<void>;
  add(rec: TrustedRecommendation): Promise<TrustedRecommendation>;
  get(id: string): Promise<TrustedRecommendation | null>;
  remove(id: string): Promise<boolean>;
  list(limit?: number): Promise<TrustedRecommendation[]>;
  search(query: RecsSearchQuery): Promise<TrustedRecommendation[]>;
}

function cloneRec(rec: TrustedRecommendation): TrustedRecommendation {
  return {
    ...rec,
    tags: [...rec.tags],
  };
}

function matchesSearchQuery(rec: TrustedRecommendation, query: RecsSearchQuery): boolean {
  const categoryFilter = query.category?.trim().toLowerCase();
  if (categoryFilter && !rec.category.toLowerCase().includes(categoryFilter)) {
    return false;
  }

  const cityFilter = query.city?.trim().toLowerCase();
  if (cityFilter && !(rec.city ?? '').toLowerCase().includes(cityFilter)) {
    return false;
  }

  const qFilter = query.q?.trim().toLowerCase();
  if (qFilter) {
    const inName = rec.name.toLowerCase().includes(qFilter);
    const inCategory = rec.category.toLowerCase().includes(qFilter);
    const inCity = (rec.city ?? '').toLowerCase().includes(qFilter);
    const inNotes = rec.notes.toLowerCase().includes(qFilter);
    const inTags = rec.tags.some((t) => t.toLowerCase().includes(qFilter));
    if (!inName && !inCategory && !inCity && !inNotes && !inTags) {
      return false;
    }
  }

  return true;
}

export class MemoryRecsStore implements BridgeRecsStore {
  public readonly driver = 'memory' as const;
  private readonly recs = new Map<string, TrustedRecommendation>();

  async init(): Promise<void> {}

  async add(rec: TrustedRecommendation): Promise<TrustedRecommendation> {
    const stored = cloneRec(rec);
    this.recs.set(stored.id, stored);
    return cloneRec(stored);
  }

  async get(id: string): Promise<TrustedRecommendation | null> {
    const found = this.recs.get(id);
    return found ? cloneRec(found) : null;
  }

  async remove(id: string): Promise<boolean> {
    return this.recs.delete(id);
  }

  async list(limit = 50): Promise<TrustedRecommendation[]> {
    return Array.from(this.recs.values())
      .sort((a, b) => b.created_at - a.created_at)
      .slice(0, limit)
      .map(cloneRec);
  }

  async search(query: RecsSearchQuery): Promise<TrustedRecommendation[]> {
    const limit = query.limit ?? 50;
    return Array.from(this.recs.values())
      .filter((rec) => matchesSearchQuery(rec, query))
      .sort((a, b) => b.created_at - a.created_at)
      .slice(0, limit)
      .map(cloneRec);
  }
}

export class NeonRecsStore implements BridgeRecsStore {
  public readonly driver = 'neon' as const;
  private sql: ReturnType<typeof neon> | null = null;

  constructor(private readonly databaseUrl: string) {}

  private getSql() {
    if (!this.sql) {
      this.sql = neon(this.databaseUrl);
    }
    return this.sql;
  }

  private rowToRec(r: Record<string, unknown>): TrustedRecommendation {
    return {
      id: String(r.id),
      name: String(r.name),
      category: String(r.category),
      city: r.city === null ? null : String(r.city),
      notes: String(r.notes),
      rating: r.rating === null ? null : Number(r.rating),
      url: r.url === null ? null : String(r.url),
      tags: r.tags_json ? (JSON.parse(String(r.tags_json)) as string[]) : [],
      visibility: String(r.visibility) as TrustedRecommendation['visibility'],
      created_at: Number(r.created_at),
    };
  }

  async init(): Promise<void> {
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_recs (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        city TEXT,
        notes TEXT NOT NULL,
        rating INTEGER,
        url TEXT,
        tags_json TEXT NOT NULL DEFAULT '[]',
        visibility TEXT NOT NULL DEFAULT 'friends',
        created_at BIGINT NOT NULL
      )
    `;
  }

  async add(rec: TrustedRecommendation): Promise<TrustedRecommendation> {
    await this.getSql()`
      INSERT INTO bridge_recs (
        id, name, category, city, notes, rating, url, tags_json, visibility, created_at
      ) VALUES (
        ${rec.id},
        ${rec.name},
        ${rec.category},
        ${rec.city},
        ${rec.notes},
        ${rec.rating},
        ${rec.url},
        ${JSON.stringify(rec.tags ?? [])},
        ${rec.visibility},
        ${rec.created_at}
      )
      ON CONFLICT (id) DO UPDATE SET
        name = EXCLUDED.name,
        category = EXCLUDED.category,
        city = EXCLUDED.city,
        notes = EXCLUDED.notes,
        rating = EXCLUDED.rating,
        url = EXCLUDED.url,
        tags_json = EXCLUDED.tags_json,
        visibility = EXCLUDED.visibility
    `;
    return cloneRec(rec);
  }

  async get(id: string): Promise<TrustedRecommendation | null> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_recs WHERE id = ${id} LIMIT 1
    `) as Array<Record<string, unknown>>;
    return rows[0] ? this.rowToRec(rows[0]) : null;
  }

  async remove(id: string): Promise<boolean> {
    const rows = (await this.getSql()`
      DELETE FROM bridge_recs WHERE id = ${id} RETURNING id
    `) as Array<Record<string, unknown>>;
    return rows.length > 0;
  }

  async list(limit = 50): Promise<TrustedRecommendation[]> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_recs ORDER BY created_at DESC LIMIT ${limit}
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => this.rowToRec(r));
  }

  async search(query: RecsSearchQuery): Promise<TrustedRecommendation[]> {
    const limit = query.limit ?? 50;
    const categoryPattern = query.category?.trim() ? `%${query.category.trim()}%` : null;
    const cityPattern = query.city?.trim() ? `%${query.city.trim()}%` : null;
    const qPattern = query.q?.trim() ? `%${query.q.trim()}%` : null;

    const rows = (await this.getSql()`
      SELECT * FROM bridge_recs
      WHERE (${categoryPattern}::text IS NULL OR category ILIKE ${categoryPattern})
        AND (${cityPattern}::text IS NULL OR COALESCE(city, '') ILIKE ${cityPattern})
        AND (
          ${qPattern}::text IS NULL
          OR name ILIKE ${qPattern}
          OR category ILIKE ${qPattern}
          OR COALESCE(city, '') ILIKE ${qPattern}
          OR notes ILIKE ${qPattern}
          OR tags_json ILIKE ${qPattern}
        )
      ORDER BY created_at DESC
      LIMIT ${limit}
    `) as Array<Record<string, unknown>>;

    return rows.map((r) => this.rowToRec(r)).filter((rec) => matchesSearchQuery(rec, query));
  }
}
