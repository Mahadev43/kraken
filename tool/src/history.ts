import Database from 'better-sqlite3';
import { readFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, resolve, join } from 'node:path';
import type { ToolRunOutput } from './tools/runners.js';
import type { ToolId } from '@kraken/shared';
import type { SystemSnapshot, SnapshotSummary, SecurityFinding } from './intelligence/types.js';

export interface HistoryEntry {
  id: number;
  toolId: ToolId;
  status: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  summary: string;
  scope: string | null;
}

const REDACTION_PATTERNS = [
  /bearer\s+[a-zA-Z0-9_\-.]+/gi,
  /(?:password|passwd|token|secret|key|api_key|auth)\s*[:=]\s*['"]?[^\s'",;]+['"]?/gi,
  /[0-9a-f]{4}\s+(?:[0-9a-f]{2}\s+){8,}[^\n]*/gi
];

export function redactSensitiveData(input: string): string {
  let redacted = input;
  for (const pattern of REDACTION_PATTERNS) {
    redacted = redacted.replace(pattern, '[REDACTED]');
  }
  return redacted;
}

export function findWorkspaceRoot(startDir: string = process.cwd()): string {
  let curr = resolve(startDir);
  while (true) {
    const pkgPath = join(curr, 'package.json');
    if (existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
        if (pkg.name === 'kraken-security-center' || (existsSync(join(curr, 'tool')) && existsSync(join(curr, 'apps')))) {
          return curr;
        }
      } catch {
        // ignore JSON parse error
      }
    }
    const parent = dirname(curr);
    if (parent === curr) break;
    curr = parent;
  }
  return process.cwd();
}

export function resolveDbPath(): string {
  if (process.env.DATABASE_PATH) {
    return resolve(process.env.DATABASE_PATH);
  }
  const root = findWorkspaceRoot();
  return resolve(root, 'data/kraken.sqlite');
}

export interface HistoryStoreStatus {
  available: boolean;
  path: string;
  count: number;
  error?: string | null | undefined;
}

export class HistoryStore {
  private db: Database.Database | null = null;
  private dbPath: string;
  private inMemoryHistory: HistoryEntry[] = [];
  private inMemorySnapshots: SystemSnapshot[] = [];
  private inMemoryFindings: SecurityFinding[] = [];
  private nextInMemoryId = 1;
  private nextInMemorySnapshotId = 1;
  public initError: string | null = null;

  constructor(customPath?: string) {
    this.dbPath = customPath ?? resolveDbPath();
    this.initDatabase();
  }

  private initDatabase() {
    this.initError = null;
    try {
      mkdirSync(dirname(this.dbPath), { recursive: true });
      this.db = new Database(this.dbPath);
      this.db.pragma('journal_mode = WAL');
      this.db.pragma('foreign_keys = ON');

      this.db.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS executions(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          tool_id TEXT NOT NULL,
          status TEXT NOT NULL,
          started_at TEXT NOT NULL,
          finished_at TEXT NOT NULL,
          duration_ms INTEGER NOT NULL,
          summary TEXT NOT NULL,
          result_json TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_executions_created ON executions(id DESC);
        CREATE INDEX IF NOT EXISTS idx_executions_tool_status ON executions(tool_id,status);
      `);

      this.db.prepare('INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(1,?)').run(
        new Date().toISOString()
      );

      // Migration 2: Add scope column idempotently
      const v2 = this.db.prepare('SELECT 1 FROM schema_migrations WHERE version = 2').get();
      if (!v2) {
        const tableInfo = this.db.prepare('PRAGMA table_info(executions)').all() as Array<{ name: string }>;
        if (!tableInfo.some((c) => c.name === 'scope')) {
          this.db.exec('ALTER TABLE executions ADD COLUMN scope TEXT;');
        }
        this.db.prepare('INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(2,?)').run(
          new Date().toISOString()
        );
      }

      // Migration 3: Add snapshots and findings tables idempotently
      const v3 = this.db.prepare('SELECT 1 FROM schema_migrations WHERE version = 3').get();
      if (!v3) {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS snapshots(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            is_baseline INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            metadata_json TEXT NOT NULL,
            sockets_json TEXT NOT NULL,
            services_json TEXT NOT NULL,
            firewall_json TEXT NOT NULL,
            tool_status_json TEXT NOT NULL,
            findings_json TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_snapshots_created ON snapshots(id DESC);
          CREATE INDEX IF NOT EXISTS idx_snapshots_baseline ON snapshots(is_baseline);

          CREATE TABLE IF NOT EXISTS findings(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id TEXT NOT NULL,
            snapshot_id INTEGER,
            execution_id INTEGER,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            source_tool TEXT NOT NULL,
            confidence TEXT NOT NULL,
            data_json TEXT NOT NULL,
            created_at TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
          CREATE INDEX IF NOT EXISTS idx_findings_tool ON findings(source_tool);
        `);
        this.db.prepare('INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(3,?)').run(
          new Date().toISOString()
        );
      }
    } catch (err) {
      this.initError = err instanceof Error ? err.message : String(err);
      console.warn(`[Kraken History] Failed to initialize SQLite database at ${this.dbPath}:`, this.initError);
      // Fallback gracefully to in-memory history if DB fails
      this.db = null;
    }
  }

  recordExecution(result: ToolRunOutput): number {
    const finishedAt = new Date().toISOString();
    const startedAt = new Date(Date.now() - result.durationMs).toISOString();
    const safeSummary = redactSensitiveData(result.summary.slice(0, 2000));
    const safeScope = result.scope ? redactSensitiveData(result.scope.slice(0, 512)) : null;

    if (this.db) {
      try {
        const safeResultJson = JSON.stringify({
          toolId: result.toolId,
          status: result.status,
          summary: safeSummary,
          scope: safeScope,
          durationMs: result.durationMs,
          warnings: result.warnings,
          errors: result.errors,
          evidenceCount: result.evidence.length,
          exitCode: result.exitCode ?? null
        });

        const insert = this.db.prepare(`
          INSERT INTO executions(tool_id, status, started_at, finished_at, duration_ms, summary, result_json, scope, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);

        const info = insert.run(
          result.toolId,
          result.status,
          startedAt,
          finishedAt,
          result.durationMs,
          safeSummary,
          safeResultJson,
          safeScope,
          finishedAt
        );

        return Number(info.lastInsertRowid);
      } catch (err) {
        console.warn('[Kraken History] Failed to write execution record to SQLite:', err instanceof Error ? err.message : String(err));
        // Fall through to in-memory on DB write error
      }
    }

    const entryId = this.nextInMemoryId++;
    this.inMemoryHistory.unshift({
      id: entryId,
      toolId: result.toolId,
      status: result.status,
      startedAt,
      finishedAt,
      durationMs: result.durationMs,
      summary: safeSummary,
      scope: safeScope
    });
    return entryId;
  }

  getHistory(limit = 20): HistoryEntry[] {
    const safeLimit = Math.max(1, Math.min(100, limit));

    if (this.db) {
      try {
        const rows = this.db
          .prepare(
            'SELECT id, tool_id as toolId, status, started_at as startedAt, finished_at as finishedAt, duration_ms as durationMs, summary, scope FROM executions ORDER BY id DESC LIMIT ?'
          )
          .all(safeLimit) as HistoryEntry[];
        return rows;
      } catch (err) {
        console.warn('[Kraken History] Failed to query execution records from SQLite:', err instanceof Error ? err.message : String(err));
        // Fallback to in-memory
      }
    }

    return this.inMemoryHistory.slice(0, safeLimit);
  }

  getStatus(): HistoryStoreStatus {
    if (this.db) {
      try {
        const row = this.db.prepare('SELECT COUNT(*) as count FROM executions').get() as { count: number };
        return { available: true, path: this.dbPath, count: row.count, error: null };
      } catch (err) {
        return {
          available: false,
          path: this.dbPath,
          count: this.inMemoryHistory.length,
          error: err instanceof Error ? err.message : String(err)
        };
      }
    }
    return {
      available: false,
      path: this.dbPath,
      count: this.inMemoryHistory.length,
      error: this.initError ?? 'Database not initialized.'
    };
  }

  saveSnapshot(snapshot: SystemSnapshot, isBaseline = false): number {
    const createdAt = snapshot.createdAt || new Date().toISOString();
    const effectiveIsBaseline = isBaseline ? 1 : snapshot.isBaseline ? 1 : 0;

    if (this.db) {
      try {
        if (effectiveIsBaseline) {
          this.db.prepare('UPDATE snapshots SET is_baseline = 0 WHERE is_baseline = 1').run();
        }

        const insert = this.db.prepare(`
          INSERT INTO snapshots(name, is_baseline, created_at, metadata_json, sockets_json, services_json, firewall_json, tool_status_json, findings_json)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);

        const info = insert.run(
          snapshot.name,
          effectiveIsBaseline,
          createdAt,
          JSON.stringify(snapshot.metadata),
          JSON.stringify(snapshot.sockets),
          JSON.stringify(snapshot.services),
          JSON.stringify(snapshot.firewall),
          JSON.stringify({
            availability: snapshot.toolAvailability,
            executionStatus: snapshot.toolExecutionStatus ?? []
          }),
          JSON.stringify(snapshot.findings)
        );

        const snapshotId = Number(info.lastInsertRowid);
        this.saveFindings(snapshot.findings, snapshotId);
        return snapshotId;
      } catch (err) {
        console.warn('[Kraken History] Failed to save snapshot to SQLite:', err instanceof Error ? err.message : String(err));
      }
    }

    const snapId = this.nextInMemorySnapshotId++;
    const saved = { ...snapshot, id: snapId, isBaseline: Boolean(effectiveIsBaseline), createdAt };
    if (effectiveIsBaseline) {
      for (const s of this.inMemorySnapshots) s.isBaseline = false;
    }
    this.inMemorySnapshots.unshift(saved);
    this.saveFindings(snapshot.findings, snapId);
    return snapId;
  }

  getSnapshot(idOrKeyword: number | 'latest' | 'baseline'): SystemSnapshot | null {
    if (this.db) {
      try {
        let row: any = null;
        if (idOrKeyword === 'baseline') {
          row = this.db.prepare('SELECT * FROM snapshots WHERE is_baseline = 1 ORDER BY id DESC LIMIT 1').get();
        } else if (idOrKeyword === 'latest') {
          row = this.db.prepare('SELECT * FROM snapshots ORDER BY id DESC LIMIT 1').get();
        } else {
          row = this.db.prepare('SELECT * FROM snapshots WHERE id = ?').get(idOrKeyword);
        }

        if (row) {
          let toolAvailability: any[] = [];
          let toolExecutionStatus: any[] = [];
          try {
            const parsed = JSON.parse(row.tool_status_json);
            if (Array.isArray(parsed)) {
              toolAvailability = parsed;
            } else if (parsed && typeof parsed === 'object') {
              toolAvailability = parsed.availability ?? [];
              toolExecutionStatus = parsed.executionStatus ?? [];
            }
          } catch {}

          return {
            id: row.id,
            name: row.name,
            isBaseline: Boolean(row.is_baseline),
            createdAt: row.created_at,
            metadata: JSON.parse(row.metadata_json),
            sockets: JSON.parse(row.sockets_json),
            services: JSON.parse(row.services_json),
            firewall: JSON.parse(row.firewall_json),
            toolAvailability,
            toolExecutionStatus: toolExecutionStatus.length > 0 ? toolExecutionStatus : undefined,
            clamavDatabase: JSON.parse(row.metadata_json)?.clamavDatabase ?? { present: false, version: null },
            findings: JSON.parse(row.findings_json)
          };
        }
      } catch (err) {
        console.warn('[Kraken History] Failed to get snapshot from SQLite:', err instanceof Error ? err.message : String(err));
      }
    }

    if (idOrKeyword === 'baseline') {
      return this.inMemorySnapshots.find((s) => s.isBaseline) ?? null;
    }
    if (idOrKeyword === 'latest') {
      return this.inMemorySnapshots[0] ?? null;
    }
    return this.inMemorySnapshots.find((s) => s.id === idOrKeyword) ?? null;
  }

  listSnapshots(): SnapshotSummary[] {
    if (this.db) {
      try {
        const rows = this.db.prepare(`
          SELECT id, name, is_baseline, created_at, sockets_json, services_json, firewall_json, findings_json
          FROM snapshots
          ORDER BY id DESC
        `).all() as Array<{
          id: number;
          name: string;
          is_baseline: number;
          created_at: string;
          sockets_json: string;
          services_json: string;
          firewall_json: string;
          findings_json: string;
        }>;

        return rows.map((r) => {
          let socketsCount = 0;
          let servicesCount = 0;
          let firewallActive = false;
          let findingsCount = 0;
          try { socketsCount = JSON.parse(r.sockets_json)?.length ?? 0; } catch {}
          try { servicesCount = JSON.parse(r.services_json)?.length ?? 0; } catch {}
          try { firewallActive = JSON.parse(r.firewall_json)?.active ?? false; } catch {}
          try { findingsCount = JSON.parse(r.findings_json)?.length ?? 0; } catch {}

          return {
            id: r.id,
            name: r.name,
            isBaseline: Boolean(r.is_baseline),
            createdAt: r.created_at,
            socketsCount,
            servicesCount,
            firewallActive,
            findingsCount
          };
        });
      } catch (err) {
        console.warn('[Kraken History] Failed to list snapshots from SQLite:', err instanceof Error ? err.message : String(err));
      }
    }

    return this.inMemorySnapshots.map((s) => ({
      id: s.id ?? 1,
      name: s.name,
      isBaseline: s.isBaseline,
      createdAt: s.createdAt,
      socketsCount: s.sockets.length,
      servicesCount: s.services.length,
      firewallActive: s.firewall.active,
      findingsCount: s.findings.length
    }));
  }

  setBaseline(id: number): boolean {
    if (this.db) {
      try {
        const target = this.db.prepare('SELECT id FROM snapshots WHERE id = ?').get(id);
        if (!target) return false;
        this.db.prepare('UPDATE snapshots SET is_baseline = 0').run();
        this.db.prepare('UPDATE snapshots SET is_baseline = 1 WHERE id = ?').run(id);
        return true;
      } catch (err) {
        console.warn('[Kraken History] Failed to set baseline in SQLite:', err instanceof Error ? err.message : String(err));
        return false;
      }
    }

    const found = this.inMemorySnapshots.find((s) => s.id === id);
    if (!found) return false;
    for (const s of this.inMemorySnapshots) s.isBaseline = false;
    found.isBaseline = true;
    return true;
  }

  saveFindings(findings: SecurityFinding[], snapshotId?: number): void {
    if (!findings || findings.length === 0) return;
    const now = new Date().toISOString();

    if (this.db) {
      try {
        const insert = this.db.prepare(`
          INSERT INTO findings(finding_id, snapshot_id, execution_id, title, severity, category, source_tool, confidence, data_json, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);

        for (const f of findings) {
          insert.run(
            f.id,
            snapshotId ?? null,
            null,
            f.title,
            f.severity,
            f.category,
            f.sourceTool,
            f.confidence,
            JSON.stringify(f),
            now
          );
        }
        return;
      } catch (err) {
        console.warn('[Kraken History] Failed to insert findings in SQLite:', err instanceof Error ? err.message : String(err));
      }
    }

    this.inMemoryFindings.push(...findings);
  }

  getRecentFindings(limit = 50): SecurityFinding[] {
    const safeLimit = Math.max(1, Math.min(limit, 200));

    if (this.db) {
      try {
        const rows = this.db.prepare(`
          SELECT data_json FROM findings ORDER BY id DESC LIMIT ?
        `).all(safeLimit) as Array<{ data_json: string }>;

        return rows.map((r) => JSON.parse(r.data_json) as SecurityFinding);
      } catch (err) {
        console.warn('[Kraken History] Failed to query findings from SQLite:', err instanceof Error ? err.message : String(err));
      }
    }

    return this.inMemoryFindings.slice(-safeLimit).reverse();
  }

  getDatabase(): Database.Database | null {
    return this.db;
  }

  close() {
    if (this.db) {
      try {
        this.db.close();
      } catch {
        /* ignore */
      }
      this.db = null;
    }
  }
}

export const historyStore = new HistoryStore();
