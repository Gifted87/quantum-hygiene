import { DatabaseSync, SQLInputValue } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';

export interface SqlDriver {
  readonly dialect: 'sqlite' | 'postgres';
  exec(sql: string): Promise<void>;
  get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T | undefined>;
  all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T[]>;
  run(sql: string, ...params: unknown[]): Promise<void>;
  close(): Promise<void>;
}

/**
 * Converts SQLite-style `?` placeholders and `INSERT OR IGNORE` / `IS ?`
 * into standard PostgreSQL syntax.
 */
export function toPostgresSql(sql: string): string {
  let out = sql;

  // Convert `INSERT OR IGNORE INTO ...` -> `INSERT INTO ... ON CONFLICT DO NOTHING`
  const hasOrIgnore = /\bINSERT\s+OR\s+IGNORE\s+INTO\b/i.test(out);
  if (hasOrIgnore) {
    out = out.replace(/\bINSERT\s+OR\s+IGNORE\s+INTO\b/i, 'INSERT INTO');
    out = out.trimEnd().replace(/;$/, '') + ' ON CONFLICT DO NOTHING';
  }

  // Convert `IS ?` -> `IS NOT DISTINCT FROM ?`
  out = out.replace(/\bIS\s+\?/gi, 'IS NOT DISTINCT FROM ?');

  // Replace positional `?` with `$1, $2, ...` (ignoring `?` inside single-quoted string literals)
  let idx = 0;
  let inQuote = false;
  let result = '';
  for (let i = 0; i < out.length; i++) {
    const ch = out[i];
    if (ch === "'") {
      inQuote = !inQuote;
      result += ch;
    } else if (ch === '?' && !inQuote) {
      idx += 1;
      result += `$${idx}`;
    } else {
      result += ch;
    }
  }
  return result;
}

export class SqliteDriver implements SqlDriver {
  public readonly dialect = 'sqlite' as const;
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
  }

  async exec(sql: string): Promise<void> {
    this.db.exec(sql);
  }

  async get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T | undefined> {
    return this.db.prepare(sql).get(...(params as SQLInputValue[])) as T | undefined;
  }

  async all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T[]> {
    return this.db.prepare(sql).all(...(params as SQLInputValue[])) as T[];
  }

  async run(sql: string, ...params: unknown[]): Promise<void> {
    this.db.prepare(sql).run(...(params as SQLInputValue[]));
  }

  async close(): Promise<void> {
    this.db.close();
  }
}

/**
 * Safely URL-encodes Postgres passwords that contain unescaped special characters
 * (such as `@`, `#`, `?`, `/`, `%`, `[`, `]`) so `pg` never throws ERR_INVALID_URL.
 */
export function normalizePostgresUrl(raw: string): string {
  const clean = raw.trim().replace(/^['"]|['"]$/g, '');
  try {
    new URL(clean);
    return clean;
  } catch {
    const match = clean.match(/^(postgres(?:ql)?:\/\/)([^:]+):(.+)@([^@]+)$/i);
    if (!match) return clean;
    const [, scheme, user, pass, hostAndPath] = match;
    return `${scheme}${user}:${encodeURIComponent(pass)}@${hostAndPath}`;
  }
}

export class PostgresDriver implements SqlDriver {
  public readonly dialect = 'postgres' as const;
  private readonly pool: pg.Pool;

  constructor(connectionString: string) {
    const normalized = normalizePostgresUrl(connectionString);
    const isLocal = /localhost|127\.0\.0\.1/i.test(normalized);
    this.pool = new pg.Pool({
      connectionString: normalized,
      max: 5,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 15_000,
      ssl: isLocal ? undefined : { rejectUnauthorized: false },
    });
  }

  async exec(sql: string): Promise<void> {
    await this.pool.query(sql);
  }

  async get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T | undefined> {
    const res = await this.pool.query(toPostgresSql(sql), params);
    return (res.rows[0] as T | undefined) ?? undefined;
  }

  async all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): Promise<T[]> {
    const res = await this.pool.query(toPostgresSql(sql), params);
    return res.rows as T[];
  }

  async run(sql: string, ...params: unknown[]): Promise<void> {
    await this.pool.query(toPostgresSql(sql), params);
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
