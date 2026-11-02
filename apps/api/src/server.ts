import Fastify, { type FastifyInstance } from 'fastify';
import { spawn, type ChildProcessByStdio } from 'node:child_process';
import type { Readable } from 'node:stream';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import Database from 'better-sqlite3';
import { z } from 'zod';
import {
  HealthResponseSchema,
  PaginationSchema,
  ToolExecutionRequestSchema,
  ToolExecutionResultSchema,
  ToolMetadataSchema,
  parseNmapXml,
  parseNeighborTable,
  enrichWithNeighborTable,
  evaluateArithmeticExpression,
  type ToolExecutionResult,
  type ToolId,
  type ToolAvailability
} from '@kraken/shared';
import { registry } from './registry.js';
import { executeCommand } from './executor.js';

const env = (key: string, fallback: string) => process.env[key] || fallback;
const ConfigSchema = z.object({
  HOST: z.string().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(8787),
  OLLAMA_URL: z.string().url().default('http://127.0.0.1:11434'),
  OLLAMA_MODEL: z.string().min(1).max(200).default('qwen2.5:7b'),
  APPROVED_SUBNET: z
    .string()
    .regex(/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/)
    .refine(
      (value) => {
        const [address, prefix] = value.split('/');
        return privateIPv4(address ?? '') && Number(prefix) >= 8 && Number(prefix) <= 32;
      },
      { message: 'APPROVED_SUBNET must be an RFC1918/localhost IPv4 CIDR with prefix /8 through /32' }
    )
    .default('192.168.31.0/24'),
  DATABASE_PATH: z.string().min(1).default('./data/kraken.sqlite')
});

const parsedConfig = ConfigSchema.safeParse(process.env);
if (!parsedConfig.success)
  throw new Error(
    'Invalid Kraken configuration. Check HOST, PORT, OLLAMA_URL, OLLAMA_MODEL, APPROVED_SUBNET and DATABASE_PATH.'
  );
const config = {
  ...parsedConfig.data,
  OLLAMA_URL: parsedConfig.data.OLLAMA_URL.replace(/\/$/, ''),
  DATABASE_PATH: resolve(parsedConfig.data.DATABASE_PATH)
};

export type CommandResult = {
  ok: boolean;
  code: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  unavailable: boolean;
  permissionDenied: boolean;
};

export function runCommand(
  command: string,
  args: string[] = [],
  timeoutMs = 15_000,
  maxBytes = 32_000
): Promise<CommandResult> {
  return new Promise((resolvePromise) => {
    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    let overflow = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let child: ChildProcessByStdio<null, Readable, Readable>;

    const cleanupTimers = () => {
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (killTimer) {
        clearTimeout(killTimer);
        killTimer = undefined;
      }
    };

    const finish = (code: number | null, unavailable = false, permissionDenied = false) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      resolvePromise({
        ok: code === 0 && !timedOut && !overflow,
        code,
        stdout: stdout.slice(0, maxBytes),
        stderr: stderr.slice(0, 4000),
        durationMs: Date.now() - started,
        timedOut,
        unavailable,
        permissionDenied
      });
    };

    try {
      child = spawn(command, args, {
        shell: false,
        env: { PATH: process.env.PATH ?? '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' },
        stdio: ['ignore', 'pipe', 'pipe']
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Process could not start';
      finish(null, /ENOENT/.test(msg), /EACCES|EPERM/.test(msg));
      return;
    }

    timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGTERM');
      } catch {}
      killTimer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {}
      }, 1000);
      killTimer.unref();
      finish(null);
    }, timeoutMs);

    child.stdout.on('data', (b: Buffer) => {
      if (Buffer.byteLength(stdout) + b.length > maxBytes) {
        const remaining = Math.max(0, maxBytes - Buffer.byteLength(stdout));
        if (remaining) stdout += b.toString('utf8', 0, remaining);
        overflow = true;
        try {
          child.kill('SIGTERM');
        } catch {}
        if (!killTimer) {
          killTimer = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch {}
          }, 1000);
          killTimer.unref();
        }
      } else stdout += b.toString('utf8');
    });

    child.stderr.on('data', (b: Buffer) => {
      const cap = 4000,
        remaining = cap - Buffer.byteLength(stderr);
      if (remaining > 0) stderr += b.toString('utf8', 0, remaining);
    });

    child.on('error', (e: NodeJS.ErrnoException) => {
      if (!stderr)
        stderr =
          e.code === 'ENOENT'
            ? 'Required executable is not installed.'
            : e.code === 'EACCES'
              ? 'Permission denied starting executable.'
              : 'Process could not be started.';
      finish(null, e.code === 'ENOENT', e.code === 'EACCES' || e.code === 'EPERM');
    });

    child.on('close', (code) =>
      finish(
        code,
        false,
        /permission denied|operation not permitted|requires root privileges|root privileges are required|you don't have permission|failed to open device|eacces|eperm/i.test(
          stderr
        )
      )
    );
  });
}

export function privateIPv4(target: string): boolean {
  if (target === 'localhost') return true;
  const p = target.split('.');
  if (p.length !== 4 || p.some((x) => !/^(0|[1-9]\d{0,2})$/.test(x))) return false;
  const n = p.map(Number);
  if (n.some((x) => x < 0 || x > 255) || target !== n.join('.')) return false;
  const [a, b] = n;
  return a === 127 || a === 10 || (a === 172 && b! >= 16 && b! <= 31) || (a === 192 && b === 168);
}

function migrate(db: Database.Database) {
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(`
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
  db.prepare('INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(1,?)').run(
    new Date().toISOString()
  );

  // Migration 2: Add scope column idempotently
  const v2 = db.prepare('SELECT 1 FROM schema_migrations WHERE version = 2').get();
  if (!v2) {
    const tableInfo = db.prepare('PRAGMA table_info(executions)').all() as Array<{ name: string }>;
    if (!tableInfo.some((c) => c.name === 'scope')) {
      db.exec('ALTER TABLE executions ADD COLUMN scope TEXT;');
    }
    db.prepare('INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(2,?)').run(
      new Date().toISOString()
    );
  }

  // Migration 3: Add snapshots and findings tables idempotently
  const v3 = db.prepare('SELECT 1 FROM schema_migrations WHERE version = 3').get();
  if (!v3) {
    db.exec(`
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
    db.prepare('INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(3,?)').run(
      new Date().toISOString()
    );
  }
}

function ollamaCheck(endpoint = config.OLLAMA_URL, model = config.OLLAMA_MODEL) {
  return fetch(`${endpoint}/api/tags`, { signal: AbortSignal.timeout(1800) })
    .then(async (r) => {
      if (!r.ok) return { status: 'unavailable' as const, modelAvailable: null };
      const j = (await r.json()) as { models?: Array<{ name?: string }> };
      return { status: 'available' as const, modelAvailable: (j.models ?? []).some((m) => m.name === model) };
    })
    .catch(() => ({ status: 'unavailable' as const, modelAvailable: null }));
}

function nmapCheck() {
  return runCommand('nmap', ['--version'], 3000, 1000).then((r) => ({
    status: r.ok ? ('available' as const) : ('unavailable' as const),
    version: r.ok ? (r.stdout.split('\n')[0] ?? null) : null
  }));
}

function normalized(
  toolId: ToolId,
  status: ToolExecutionResult['status'],
  startedAt: string,
  start: number,
  summary: string,
  opts: {
    evidence?: string[];
    findings?: ToolExecutionResult['findings'];
    warnings?: string[];
    errors?: string[];
    permissionLimitations?: string[];
    exitCode?: number | null;
    scope?: string | null;
  } = {}
): ToolExecutionResult {
  const finishedAt = new Date().toISOString();
  const durationMs = Math.max(0, Date.now() - start);
  return ToolExecutionResultSchema.parse({
    executionId: null,
    toolId,
    status,
    startedAt,
    finishedAt,
    durationMs,
    startTime: startedAt,
    endTime: finishedAt,
    duration: durationMs,
    scope: opts.scope ?? null,
    evidence: opts.evidence ?? [],
    findings: opts.findings ?? [],
    warnings: opts.warnings ?? [],
    errors: opts.errors ?? [],
    permissionLimitations: opts.permissionLimitations ?? [],
    summary,
    ...(opts.exitCode === undefined ? {} : { exitCode: opts.exitCode })
  });
}

export function buildApp(
  options: {
    dbPath?: string;
    ollamaUrl?: string;
    ollamaModel?: string;
    approvedSubnet?: string;
    logger?: boolean;
  } = {}
): FastifyInstance {
  const dbPath = resolve(options.dbPath ?? config.DATABASE_PATH);
  mkdirSync(dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  migrate(db);

  const app = Fastify({ logger: options.logger ?? false, bodyLimit: 16 * 1024, requestTimeout: 65_000 });
  const started = Date.now();
  const ollamaUrl = (options.ollamaUrl ?? config.OLLAMA_URL).replace(/\/$/, '');
  const ollamaModel = options.ollamaModel ?? config.OLLAMA_MODEL;
  const approvedSubnet = options.approvedSubnet ?? config.APPROVED_SUBNET;

  app.get('/api/health', async (_req, reply) => {
    const [ollama, nmap] = await Promise.all([ollamaCheck(ollamaUrl, ollamaModel), nmapCheck()]);
    let database: 'ok' | 'unavailable' = 'ok';
    try {
      db.prepare('SELECT 1').get();
    } catch {
      database = 'unavailable';
    }
    const response = HealthResponseSchema.parse({
      status: database === 'ok' ? 'ok' : 'degraded',
      version: process.env.npm_package_version ?? '2.0.0',
      uptimeSeconds: Math.floor((Date.now() - started) / 1000),
      database: { status: database },
      ollama,
      nmap
    });
    return reply.code(database === 'ok' ? 200 : 503).send(response);
  });

  app.get('/api/tools', async () => registry.getAllMetadata());

  app.get('/api/tools/:toolId', async (req, reply) => {
    const idParsed = z.string().min(1).max(80).safeParse((req.params as { toolId?: string }).toolId);
    if (!idParsed.success || !registry.has(idParsed.data)) {
      return reply.code(404).send({ error: 'Unknown tool ID', code: 'UNKNOWN_TOOL' });
    }
    const metadata = await registry.getMetadata(idParsed.data as ToolId);
    return reply.send(metadata);
  });

  app.post('/api/tools/:toolId/run', async (req, reply) => {
    const idParsed = z.string().min(1).max(80).safeParse((req.params as { toolId?: string }).toolId);
    if (!idParsed.success || !registry.has(idParsed.data))
      return reply.code(404).send({ error: 'Unknown tool ID', code: 'UNKNOWN_TOOL' });

    const rawBody =
      req.body && typeof req.body === 'object' && !Array.isArray(req.body)
        ? (req.body as Record<string, unknown>)
        : {};
    const body = ToolExecutionRequestSchema.safeParse({ ...rawBody, toolId: idParsed.data });
    if (!body.success)
      return reply.code(400).send({
        error: 'Invalid tool arguments',
        code: 'INVALID_ARGUMENTS',
        details: body.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message }))
      });

    const toolId = body.data.toolId;
    const start = Date.now();
    const startedAt = new Date().toISOString();
    let result: ToolExecutionResult;

    if (toolId === 'calculator') {
      const calculatorArgs = body.data.arguments;
      try {
        const value =
          'expression' in calculatorArgs
            ? evaluateArithmeticExpression(calculatorArgs.expression)
            : calculatorArgs.a + calculatorArgs.b;
        const detail =
          'expression' in calculatorArgs
            ? { expression: calculatorArgs.expression, result: value }
            : { a: calculatorArgs.a, b: calculatorArgs.b, result: value };
        result = normalized('calculator', 'success', startedAt, start, `Calculated result: ${value}.`, {
          evidence: [JSON.stringify(detail)],
          scope: 'calculator'
        });
      } catch (error) {
        result = normalized('calculator', 'failed', startedAt, start, 'Calculator rejected the expression.', {
          errors: [error instanceof Error ? error.message : 'Invalid arithmetic expression'],
          scope: 'calculator'
        });
      }
    } else if (toolId === 'nmap-tcp' || toolId === 'nmap-service' || toolId === 'nmap-discovery') {
      const networkArgs = body.data.arguments;
      const target = networkArgs.target;
      const approvedSubnetOnly = toolId === 'nmap-discovery';
      if (networkArgs.approved !== true)
        return reply.code(403).send({ error: 'Explicit approval required', code: 'APPROVAL_REQUIRED' });
      if (approvedSubnetOnly) {
        if (target !== approvedSubnet)
          return reply
            .code(403)
            .send({ error: 'Discovery target is outside the configured approved subnet', code: 'TARGET_RESTRICTED' });
      } else if (!privateIPv4(target))
        return reply
          .code(403)
          .send({ error: 'Only localhost or RFC1918 private IPv4 targets are permitted', code: 'TARGET_RESTRICTED' });

      const executable = await nmapCheck();
      if (executable.status !== 'available') {
        result = normalized(toolId, 'unavailable', startedAt, start, 'Nmap is not available.', {
          errors: ['Nmap executable is missing or failed its version check.'],
          scope: target
        });
      } else {
        const cmdArgs =
          toolId === 'nmap-discovery'
            ? ['-sn', '-T3', '-oX', '-', target]
            : toolId === 'nmap-service'
              ? ['-sT', '-sV', '-T3', '--top-ports', '20', '-oX', '-', target]
              : ['-sT', '-T3', '--top-ports', '20', '-oX', '-', target];
        const cmd = await runCommand(
          'nmap',
          cmdArgs,
          toolId === 'nmap-service' ? 60_000 : toolId === 'nmap-discovery' ? 60_000 : 30_000,
          12_000
        );
        let status: ToolExecutionResult['status'] = cmd.ok
          ? 'success'
          : cmd.timedOut
            ? 'timeout'
            : cmd.permissionDenied
              ? 'permission_error'
              : cmd.unavailable
                ? 'unavailable'
                : 'failed';
        let evidence: string[] = [];
        let warnings: string[] = [];
        let errors: string[] = [];
        let summary = cmd.ok
          ? 'Nmap completed.'
          : cmd.timedOut
            ? 'Nmap exceeded its execution timeout.'
            : cmd.unavailable
              ? 'Nmap executable is unavailable.'
              : 'Nmap did not complete successfully.';
        if (cmd.ok) {
          try {
            const parsed = parseNmapXml(cmd.stdout);
            if (toolId === 'nmap-discovery') {
              let enrichedHosts = parsed.discoveredHosts;
              try {
                const neighCmd = await runCommand('ip', ['neigh', 'show'], 3_000, 32_768);
                if (neighCmd.ok && neighCmd.stdout) {
                  const neighborMap = parseNeighborTable(neighCmd.stdout);
                  if (neighborMap.size > 0) {
                    enrichedHosts = enrichWithNeighborTable(enrichedHosts, neighborMap);
                  }
                }
              } catch {
                /* neighbor enrichment failure is non-fatal */
              }
              const discoveryData = {
                status: 'success',
                subnet: target,
                hostsDiscovered: enrichedHosts.length,
                hosts: enrichedHosts
              };
              evidence = [
                JSON.stringify({
                  source: 'nmap-xml',
                  discovery: discoveryData,
                  ports: parsed.ports,
                  hosts: parsed.hosts,
                  discoveredHosts: enrichedHosts
                })
              ];
              summary = `Nmap discovery completed. Hosts reported: ${enrichedHosts.map((h) => h.ipv4).join(', ') || 'none in output'}.`;
            } else {
              evidence = [
                JSON.stringify({
                  source: 'nmap-xml',
                  ports: parsed.ports,
                  hosts: parsed.hosts,
                  discoveredHosts: parsed.discoveredHosts
                })
              ];
              summary = `Nmap completed. Port states:\n${parsed.summary}`;
            }
          } catch (error) {
            status = 'failed';
            summary = 'Nmap output could not be verified.';
            errors.push(error instanceof Error ? error.message : 'Malformed Nmap output.');
          }
        } else {
          errors.push(cmd.timedOut ? 'Nmap timed out; results are incomplete.' : cmd.stderr || 'Nmap exited unsuccessfully.');
          if (cmd.stdout) warnings.push('Partial stdout was not treated as verified scan evidence.');
        }
        if (cmd.stdout.length >= 12_000) warnings.push('Output was truncated at the configured limit.');
        result = normalized(toolId, status, startedAt, start, summary, {
          evidence,
          warnings,
          errors,
          permissionLimitations: cmd.permissionDenied ? ['The current user lacks permission for this operation.'] : [],
          exitCode: cmd.code,
          scope: target
        });
      }
    } else {
      // One of the 10 security tools: ss, systemctl, ufw, nftables, journalctl, lynis, clamav, auditd, tshark, rkhunter
      const toolDef = registry.get(toolId)!;
      const toolArgs = body.data.arguments as Record<string, unknown>;

      if (toolDef.approvalRequired && toolArgs.approved !== true) {
        return reply.code(403).send({ error: 'Explicit approval required', code: 'APPROVAL_REQUIRED' });
      }

      const avail = await toolDef.checkAvailability();
      const status: ToolExecutionResult['status'] = !avail.installed
        ? 'unavailable'
        : avail.permissionLimited
          ? 'permission_error'
          : 'not_run';

      result = normalized(
        toolId,
        status,
        startedAt,
        start,
        `${toolDef.name} readiness verified for Milestone 3.1. Deep inspection scheduled for assigned milestone.`,
        {
          evidence: [JSON.stringify({ tool: toolId, readiness: avail })],
          warnings: avail.permissionLimited && avail.statusReason ? [avail.statusReason] : [],
          errors: !avail.installed && avail.statusReason ? [avail.statusReason] : [],
          permissionLimitations: avail.permissionLimited && avail.statusReason ? [avail.statusReason] : [],
          scope: (toolArgs.scope as string) ?? (toolArgs.service as string) ?? (toolArgs.path as string) ?? toolId
        }
      );
    }

    const record = db
      .prepare(
        'INSERT INTO executions(tool_id,status,started_at,finished_at,duration_ms,summary,result_json,scope,created_at) VALUES(?,?,?,?,?,?,?,?,?)'
      )
      .run(
        result.toolId,
        result.status,
        result.startedAt,
        result.finishedAt,
        result.durationMs,
        result.summary,
        JSON.stringify(result),
        result.scope ?? null,
        new Date().toISOString()
      );
    result.executionId = Number(record.lastInsertRowid);
    db.prepare('UPDATE executions SET result_json=? WHERE id=?').run(JSON.stringify(result), result.executionId);
    return reply
      .code(
        result.status === 'success'
          ? 200
          : result.status === 'unavailable'
            ? 503
            : result.status === 'permission_error'
              ? 403
              : result.status === 'failed'
                ? 502
                : 200
      )
      .send(result);
  });

  app.get('/api/history', async (req, reply) => {
    const q = PaginationSchema.safeParse(req.query);
    if (!q.success)
      return reply.code(400).send({
        error: 'Invalid pagination or filters',
        code: 'INVALID_QUERY',
        details: q.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message }))
      });
    const { limit, offset, toolId, status } = q.data;
    let sql = 'SELECT id,tool_id,status,started_at,finished_at,duration_ms,summary,result_json FROM executions WHERE 1=1';
    const params: (string | number)[] = [];
    if (toolId) {
      sql += ' AND tool_id=?';
      params.push(toolId);
    }
    if (status) {
      sql += ' AND status=?';
      params.push(status);
    }
    sql += ' ORDER BY id DESC LIMIT ? OFFSET ?';
    params.push(limit, offset);
    const rows = db.prepare(sql).all(...params) as Array<{
      id: number;
      tool_id: ToolId;
      status: ToolExecutionResult['status'];
      started_at: string;
      finished_at: string;
      duration_ms: number;
      summary: string;
      result_json: string;
    }>;
    return {
      items: rows.map((r) => ({
        id: r.id,
        toolId: r.tool_id,
        status: r.status,
        startedAt: r.started_at,
        finishedAt: r.finished_at,
        durationMs: r.duration_ms,
        summary: r.summary,
        result: JSON.parse(r.result_json)
      })),
      limit,
      offset
    };
  });

  app.get('/api/history/:id', async (req, reply) => {
    const parsed = z.coerce.number().int().positive().safeParse((req.params as { id: string }).id);
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid history ID', code: 'INVALID_ID' });
    const row = db
      .prepare('SELECT id,tool_id,status,started_at,finished_at,duration_ms,summary,result_json FROM executions WHERE id=?')
      .get(parsed.data) as
      | {
          id: number;
          tool_id: ToolId;
          status: ToolExecutionResult['status'];
          started_at: string;
          finished_at: string;
          duration_ms: number;
          summary: string;
          result_json: string;
        }
      | undefined;
    if (!row) return reply.code(404).send({ error: 'History record not found', code: 'NOT_FOUND' });
    return {
      id: row.id,
      toolId: row.tool_id,
      status: row.status,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
      durationMs: row.duration_ms,
      summary: row.summary,
      result: JSON.parse(row.result_json)
    };
  });

  app.setNotFoundHandler((_req, reply) => reply.code(404).send({ error: 'Route not found', code: 'NOT_FOUND' }));
  app.setErrorHandler((error, _req, reply) => {
    const message = error instanceof Error ? error.message : String(error);
    app.log.error({ err: message }, 'Request failed');
    return reply.code(500).send({ error: 'Internal server error', code: 'INTERNAL_ERROR' });
  });
  app.addHook('onClose', async () => {
    db.close();
  });
  return app;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const app = buildApp();
  app
    .listen({ host: config.HOST, port: config.PORT })
    .then((address) => app.log.info(`Kraken API listening at ${address}`))
    .catch((error) => {
      app.log.error(error);
      process.exitCode = 1;
    });
  for (const signal of ['SIGINT', 'SIGTERM'] as const)
    process.on(signal, () => {
      void app.close().finally(() => process.exit(0));
    });
}
