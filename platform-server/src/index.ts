import Fastify from 'fastify';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import fastifyMultipart from '@fastify/multipart';
import { Pool, types as pgTypes } from 'pg';

// PG 驱动默认把 `timestamp without time zone` 按"本地时区"解析成 Date。
// 但我们的 DB TIMEZONE=UTC，所有列值都是 UTC，应该按 UTC 解析。
// OID 1114 = timestamp without time zone
pgTypes.setTypeParser(1114, (val: string) => {
  // val 形如 "2026-05-08 07:29:47.511"；当作 UTC 解析，返回 Date
  return val ? new Date(val.replace(' ', 'T') + 'Z') : null as any;
});
import { z } from 'zod';
import path from 'path';
import { fileURLToPath } from 'url';
import { existsSync, readFileSync, writeFileSync, mkdirSync, createReadStream, statSync, unlinkSync } from 'fs';
import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { pipeline } from 'stream/promises';
import bcrypt from 'bcrypt';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

loadEnvFile();

const fastify = Fastify({
  logger: true,
  bodyLimit: parseInt(process.env.REQUEST_BODY_LIMIT || `${2 * 1024 * 1024}`, 10),
});

const MAX_BATCH_SIZE = parseInt(process.env.MAX_BATCH_SIZE || '1000', 10);
const AUTH_REALM = 'Openclaw Security Platform';
const TERMINAL_AUTH_REQUIRED = process.env.TERMINAL_AUTH_REQUIRED !== 'false';
const AUTH_FAILURE_LIMIT = parseInt(process.env.AUTH_FAILURE_LIMIT || '10', 10);
const AUTH_LOCK_SECONDS = parseInt(process.env.AUTH_LOCK_SECONDS || '900', 10);
const RATE_LIMIT_WINDOW_MS = parseInt(process.env.AUTH_RATE_LIMIT_WINDOW_MS || '60000', 10);
const RATE_LIMIT_MAX = parseInt(process.env.AUTH_RATE_LIMIT_MAX || '60', 10);

const rateLimitBuckets = new Map<string, { count: number; resetAt: number }>();

function loadEnvFile(): void {
  const envPath = path.resolve(process.cwd(), '.env');
  if (!existsSync(envPath)) return;

  for (const line of readFileSync(envPath, 'utf-8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (!match || process.env[match[1]] !== undefined) continue;

    let value = match[2].trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    process.env[match[1]] = value;
  }
}

function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function hashTokenSecret(secret: string): string {
  return createHash('sha256').update(secret).digest('hex');
}

function tokenHint(token: string): string {
  return `${token.slice(0, 10)}...${token.slice(-6)}`;
}

async function verifyTokenSecret(secret: string, storedHash: string): Promise<boolean> {
  if (storedHash.startsWith('$2')) {
    return bcrypt.compare(secret, storedHash);
  }
  return safeEqual(hashTokenSecret(secret), storedHash);
}

function isReportingEndpoint(url: string): boolean {
  return url.startsWith('/api/v1/terminal/');
}

function isTerminalRegisterEndpoint(url: string): boolean {
  return url.startsWith('/api/v1/terminal/register');
}

/**
 * Agent tgz 下载入口：只用 Agent Bearer Token 鉴权，不走 admin auth
 */
function isAgentDownloadEndpoint(url: string): boolean {
  return url.startsWith('/agents/');
}

function extractBearerToken(authHeader?: string): string | null {
  if (!authHeader?.startsWith('Bearer ')) return null;
  const token = authHeader.slice('Bearer '.length).trim();
  return token || null;
}

function parseAgentToken(rawToken: string): { clientId: string; secret: string } | null {
  const match = rawToken.match(/^agt\.([A-Za-z0-9_:-]+)\.([A-Za-z0-9_-]+)$/);
  if (!match) return null;
  return { clientId: match[1], secret: match[2] };
}

function buildAgentToken(clientId: string, secret: string): string {
  return `agt.${clientId}.${secret}`;
}

function checkRateLimit(key: string): boolean {
  const now = Date.now();
  const bucket = rateLimitBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    rateLimitBuckets.set(key, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }
  bucket.count += 1;
  return bucket.count <= RATE_LIMIT_MAX;
}

async function auditAuth(eventType: string, request: any, clientId: string | null, details: Record<string, unknown> = {}): Promise<void> {
  try {
    await pool.query(
      `INSERT INTO auth_audit_logs (client_id, event_type, ip_address, user_agent, details)
       VALUES ($1, $2, $3, $4, $5)`,
      [clientId, eventType, request.ip, request.headers['user-agent'] || '', JSON.stringify(details)]
    );
  } catch {
    // Auth audit must never break the request path.
  }
}

async function failClientAuth(clientId: string | null, request: any, reply: any, reason: string) {
  if (clientId) {
    await pool.query(
      `UPDATE clients SET
         failed_auth_count = failed_auth_count + 1,
         locked_until = CASE
           WHEN failed_auth_count + 1 >= $2 THEN NOW() + ($3 || ' seconds')::interval
           ELSE locked_until
         END
       WHERE client_id = $1`,
      [clientId, AUTH_FAILURE_LIMIT, AUTH_LOCK_SECONDS]
    );
  }
  await auditAuth('auth_failed', request, clientId, { reason });
  return reply.code(401).send({ error: 'Unauthorized' });
}

async function authenticateTerminalRequest(request: any, reply: any): Promise<boolean> {
  if (!TERMINAL_AUTH_REQUIRED) return true;

  const rawToken = extractBearerToken(request.headers.authorization);
  const parsedForLimit = rawToken ? parseAgentToken(rawToken) : null;
  const limiterKey = parsedForLimit?.clientId
    ? `client:${parsedForLimit.clientId}:${request.url}`
    : `ip:${request.ip}:${request.url}`;
  if (!checkRateLimit(limiterKey)) {
    await auditAuth('auth_rate_limited', request, null, { url: request.url });
    reply.code(429).send({ error: 'Too many authentication attempts' });
    return false;
  }

  if (!rawToken) {
    await failClientAuth(null, request, reply, 'missing_bearer_token');
    return false;
  }

  const parsed = parseAgentToken(rawToken);
  if (!parsed) {
    await failClientAuth(null, request, reply, 'malformed_agent_token');
    return false;
  }

  const result = await pool.query(
    `SELECT client_id, client_secret_hash, pod_id, cluster_name, namespace, status, locked_until
     FROM clients WHERE client_id = $1`,
    [parsed.clientId]
  );
  const clientRow = result.rows[0];
  if (!clientRow) {
    await failClientAuth(parsed.clientId, request, reply, 'unknown_client');
    return false;
  }
  if (clientRow.status !== 'active') {
    await failClientAuth(parsed.clientId, request, reply, `client_${clientRow.status}`);
    return false;
  }
  if (clientRow.locked_until && new Date(clientRow.locked_until).getTime() > Date.now()) {
    await auditAuth('auth_locked', request, parsed.clientId, { locked_until: clientRow.locked_until });
    reply.code(423).send({ error: 'Client token is temporarily locked' });
    return false;
  }

  const ok = await verifyTokenSecret(parsed.secret, clientRow.client_secret_hash);
  if (!ok) {
    await failClientAuth(parsed.clientId, request, reply, 'invalid_secret');
    return false;
  }

  request.clientAuth = clientRow;
  await pool.query(
    `UPDATE clients SET failed_auth_count = 0, locked_until = NULL, last_seen = NOW()
     WHERE client_id = $1`,
    [parsed.clientId]
  );
  return true;
}

function parseBasicAuth(header: string): { username: string; password: string } | null {
  if (!header.startsWith('Basic ')) return null;
  try {
    const decoded = Buffer.from(header.slice('Basic '.length), 'base64').toString('utf-8');
    const separator = decoded.indexOf(':');
    if (separator < 0) return null;
    return {
      username: decoded.slice(0, separator),
      password: decoded.slice(separator + 1),
    };
  } catch {
    return null;
  }
}

function isAuthorized(authHeader?: string): boolean {
  if (!authHeader) return false;

  const token = process.env.PLATFORM_AUTH_TOKEN || process.env.ADMIN_TOKEN || '';
  if (token && authHeader.startsWith('Bearer ')) {
    return safeEqual(authHeader.slice('Bearer '.length), token);
  }

  const password = process.env.PLATFORM_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD || '';
  if (!password) return false;

  const username = process.env.PLATFORM_ADMIN_USERNAME || process.env.ADMIN_USERNAME || 'admin';
  const basic = parseBasicAuth(authHeader);
  return Boolean(basic && safeEqual(basic.username, username) && safeEqual(basic.password, password));
}

function isAuthConfigured(): boolean {
  return Boolean(process.env.PLATFORM_AUTH_TOKEN || process.env.ADMIN_TOKEN || process.env.PLATFORM_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD);
}

function parseLimit(value: unknown, defaultValue: number, maxValue = MAX_BATCH_SIZE): number {
  const parsed = parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) return defaultValue;
  return Math.min(parsed, maxValue);
}

function getBatch<T>(reply: any, values: unknown, fieldName: string): T[] | null {
  if (!Array.isArray(values)) {
    reply.code(400).send({ error: `${fieldName} must be an array` });
    return null;
  }
  if (values.length > MAX_BATCH_SIZE) {
    reply.code(413).send({ error: `${fieldName} exceeds max batch size ${MAX_BATCH_SIZE}` });
    return null;
  }
  return values as T[];
}

function nextPolicyVersion(): string {
  return `${Date.now().toString(36)}_${randomBytes(3).toString('hex')}`;
}

async function bumpPolicyVersion(client = pool): Promise<string> {
  const version = nextPolicyVersion();
  await client.query(
    `INSERT INTO guard_policy (id, policy_version, updated_at)
     VALUES (1, $1, NOW())
     ON CONFLICT (id)
     DO UPDATE SET policy_version = EXCLUDED.policy_version, updated_at = NOW()`,
    [version]
  );
  return version;
}

type GuardRuleRow = {
  id: number;
  rule_id: string;
  name: string;
  description: string | null;
  category: string;
  tags: string[];
  severity: 'critical' | 'high' | 'medium' | 'low';
  applies_to: string[];
  engine: 'regex' | 'keyword' | 'ast' | 'llm' | 'hybrid' | 'custom';
  engine_config: Record<string, unknown>;
  decision_mode: 'deterministic' | 'probabilistic';
  confidence_threshold: string | null;
  execution_mode: 'sync' | 'async';
  reason: string;
  references: string[];
  false_positive: string | null;
  test_positive: string[];
  test_negative: string[];
  status: 'draft' | 'testing' | 'published' | 'deprecated';
  version: number;
  enabled: boolean;
  last_modified_source: 'ui' | 'yaml' | 'api';
  updated_at?: string | Date;
};

type GuardPolicyRow = {
  policy_version: string;
  block_on_violation: boolean;
  block_severity: string[];
  heartbeat_interval: number;
  enabled: boolean;
  target_scope: 'all' | 'pods' | 'groups';
  target_pod_ids: string[];
  target_groups: string[];
};

// OpenClaw hook 点：标准枚举，与 guard-client 对齐
const OP_POINTS = ['exec', 'write', 'edit'] as const;
type OpPoint = typeof OP_POINTS[number];

function toClientRule(row: GuardRuleRow) {
  return {
    id: row.rule_id,
    name: row.name,
    severity: row.severity,
    category: row.category,
    applies_to: row.applies_to,
    engine: row.engine,
    engine_config: row.engine_config || {},
    decision_mode: row.decision_mode,
    confidence_threshold: row.confidence_threshold !== null ? Number(row.confidence_threshold) : null,
    execution_mode: row.execution_mode,
    reason: row.reason,
  };
}

/**
 * 识别请求的修改来源：
 *   X-Source: ui    （Web UI 调用）
 *   X-Source: yaml  （rules-sync CLI 调用）
 *   X-Source: api   （其他 API 调用，默认）
 */
function getRequestSource(request: any): 'ui' | 'yaml' | 'api' {
  const raw = String(request.headers['x-source'] || '').toLowerCase();
  if (raw === 'ui' || raw === 'yaml' || raw === 'api') return raw;
  return 'api';
}

function getRequestActor(request: any): string {
  const actor = request.headers['x-actor'];
  return typeof actor === 'string' ? actor.slice(0, 128) : '';
}

function countRulesByOp(rules: Array<{ applies_to: string[] }>): Record<OpPoint, number> {
  const counts: Record<OpPoint, number> = { exec: 0, write: 0, edit: 0 };
  for (const rule of rules) {
    for (const op of rule.applies_to || []) {
      if (op in counts) counts[op as OpPoint] += 1;
    }
  }
  return counts;
}

function normalizeStringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.map(item => String(item).trim()).filter(Boolean)
    : [];
}

function targetGroupKey(clusterName?: string, namespace?: string): string {
  return `${clusterName || 'default'}/${namespace || 'default'}`;
}

function policyTargetMatchesPod(policy: GuardPolicyRow, pod: { pod_id?: string; agent_id?: string; display_name?: string; cluster_name?: string; namespace?: string }): boolean {
  if (policy.target_scope === 'all') return true;
  if (policy.target_scope === 'pods') {
    const targets = normalizeStringArray(policy.target_pod_ids);
    const identities = [pod.agent_id, pod.pod_id, pod.display_name]
      .map(value => String(value || '').trim())
      .filter(Boolean);
    return identities.some(identity => targets.includes(identity));
  }
  if (policy.target_scope === 'groups') {
    return normalizeStringArray(policy.target_groups).includes(targetGroupKey(pod.cluster_name, pod.namespace));
  }
  return true;
}

function policyAppliesToPod(policy: GuardPolicyRow, pod: { pod_id?: string; agent_id?: string; display_name?: string; cluster_name?: string; namespace?: string }): boolean {
  return policy.enabled !== false && policyTargetMatchesPod(policy, pod);
}

// ============================================================
// 多策略合并逻辑（Phase A）
// ============================================================

type PolicyMode = 'monitor' | 'enforce';

type PolicyRow = {
  policy_id: string;
  name: string;
  description: string | null;
  rule_ids: string[];
  default_mode: PolicyMode;
  rule_overrides: Record<string, PolicyMode>;
  block_severity: string[];
  heartbeat_interval: number;
  enabled: boolean;
  is_builtin: boolean;
};

type EffectivePolicyResult = {
  policies: PolicyRow[];                             // 命中此机器的所有 enabled 策略
  merged_rule_ids: string[];                         // 去重后的规则 ID 集合
  rule_mode_map: Record<string, PolicyMode>;         // 每条规则的最终模式（多策略合并后）
  has_enforce: boolean;                              // 是否有任何规则处于 enforce 模式（UI hint）
  block_severity: string[];
  heartbeat_interval: number;
  used_legacy_fallback: boolean;                     // 是否用了 guard_policy 兜底
};

/** 两个 mode 取更严格（enforce > monitor） */
function strongerMode(a: PolicyMode, b: PolicyMode): PolicyMode {
  if (a === 'enforce' || b === 'enforce') return 'enforce';
  return 'monitor';
}

/**
 * 计算某机器生效的策略：查所有 bindings 命中的 enabled 策略，合并规则 + 运行参数
 * 如果没有任何策略命中 → 回退到旧 guard_policy 兜底
 */
async function computeEffectivePolicy(pod: {
  pod_id?: string;
  agent_id?: string;
  display_name?: string;
  cluster_name?: string;
  namespace?: string;
  labels?: Record<string, string> | null;
}): Promise<EffectivePolicyResult> {
  const groupKey = targetGroupKey(pod.cluster_name, pod.namespace);
  const machineIdentities = [pod.agent_id, pod.pod_id, pod.display_name]
    .map(v => (v ? String(v).trim() : ''))
    .filter(Boolean);

  // 合并系统标签 + 用户标签（用户优先）
  const podLabels: Record<string, string> = {
    ...computeSystemLabels(pod),
    ...(pod.labels || {}),
  };

  // 先查"有可能命中"的策略：
  //   target_type='all'
  //   target_type='machine' AND target_value IN identities
  //   target_type='group'   AND (target_value = groupKey 或 target_value 以 'label:' 开头)
  const bindingResult = await pool.query<PolicyRow & { _binding_target_type: string; _binding_target_value: string | null }>(
    `SELECT p.policy_id, p.name, p.description, p.rule_ids,
            p.default_mode, p.rule_overrides,
            p.block_severity, p.heartbeat_interval,
            p.enabled, p.is_builtin,
            b.target_type AS _binding_target_type,
            b.target_value AS _binding_target_value
     FROM guard_policies p
     JOIN guard_policy_bindings b ON b.policy_id = p.policy_id
     WHERE p.enabled = TRUE AND (
       b.target_type = 'all'
       OR (b.target_type = 'machine' AND b.target_value = ANY($1::text[]))
       OR (b.target_type = 'group' AND b.target_value = $2)
       OR (b.target_type = 'group' AND b.target_value LIKE 'label:%')
     )
     ORDER BY p.is_builtin DESC, p.policy_id ASC`,
    [machineIdentities.length ? machineIdentities : [''], groupKey]
  );

  // 对 label: 前缀的 binding 做标签选择器过滤
  const matchedMap = new Map<string, PolicyRow>();
  for (const row of bindingResult.rows) {
    const tType = row._binding_target_type;
    const tValue = row._binding_target_value;
    if (tType === 'group' && tValue && tValue.startsWith('label:')) {
      const exprs = parseLabelSelector(tValue);
      if (!matchLabels(podLabels, exprs)) continue;
    }
    // 其它情况已经在 SQL 里过滤
    if (!matchedMap.has(row.policy_id)) {
      // 去掉临时字段
      const { _binding_target_type, _binding_target_value, ...cleaned } = row as any;
      matchedMap.set(row.policy_id, cleaned);
    }
  }

  const policies = Array.from(matchedMap.values());

  if (policies.length === 0) {
    // 没有任何策略命中 → 回退到旧 guard_policy（兜底）
    const legacyResult = await pool.query<GuardPolicyRow>(
      `SELECT policy_version, block_on_violation, block_severity, heartbeat_interval, enabled,
              target_scope, target_pod_ids, target_groups
       FROM guard_policy WHERE id = 1`
    );
    const legacy = legacyResult.rows[0];
    if (legacy && legacy.enabled !== false && policyTargetMatchesPod(legacy, pod)) {
      // 回退：用旧 policy + 所有 enabled rules
      const ruleIdsResult = await pool.query<{ rule_id: string }>(
        `SELECT rule_id FROM guard_rules WHERE enabled = TRUE AND status = 'published'`
      );
      return {
        policies: [],
        merged_rule_ids: ruleIdsResult.rows.map(r => r.rule_id),
        rule_mode_map: Object.fromEntries(ruleIdsResult.rows.map(r => [r.rule_id, 'monitor' as PolicyMode])),
        has_enforce: false,
        block_severity: legacy.block_severity || ['critical'],
        heartbeat_interval: legacy.heartbeat_interval || 30,
        used_legacy_fallback: true,
      };
    }
    return {
      policies: [],
      merged_rule_ids: [],
      rule_mode_map: {},
      has_enforce: false,
      block_severity: ['critical'],
      heartbeat_interval: 30,
      used_legacy_fallback: false,
    };
  }

  // 合并多策略：对每条规则计算最终 mode
  const ruleIdSet = new Set<string>();
  const ruleModeMap: Record<string, PolicyMode> = {};
  const severitySet = new Set<string>();
  let mergedHeartbeat = Infinity;
  for (const p of policies) {
    const overrides = (p.rule_overrides || {}) as Record<string, PolicyMode>;
    for (const rid of p.rule_ids || []) {
      ruleIdSet.add(rid);
      // 该策略对这条规则的模式
      const ruleMode: PolicyMode = overrides[rid] || p.default_mode;
      // 与已合并 mode 取更严格
      ruleModeMap[rid] = ruleModeMap[rid]
        ? strongerMode(ruleModeMap[rid], ruleMode)
        : ruleMode;
    }
    for (const s of p.block_severity || []) severitySet.add(s);
    if (p.heartbeat_interval && p.heartbeat_interval < mergedHeartbeat) {
      mergedHeartbeat = p.heartbeat_interval;
    }
  }
  if (!Number.isFinite(mergedHeartbeat)) mergedHeartbeat = 30;

  const hasEnforce = Object.values(ruleModeMap).includes('enforce');

  return {
    policies,
    merged_rule_ids: Array.from(ruleIdSet),
    rule_mode_map: ruleModeMap,
    has_enforce: hasEnforce,
    block_severity: severitySet.size > 0 ? Array.from(severitySet) : ['critical'],
    heartbeat_interval: mergedHeartbeat,
    used_legacy_fallback: false,
  };
}

/**
 * 根据 rule_id 集合拉取规则详情，按 id 排序
 */
async function loadRulesByIds(ruleIds: string[]): Promise<ReturnType<typeof toClientRule>[]> {
  if (ruleIds.length === 0) return [];
  const result = await pool.query<GuardRuleRow>(
    `SELECT id, rule_id, name, description, category, tags, severity, applies_to,
            engine, engine_config, decision_mode, confidence_threshold, execution_mode,
            reason, "references", false_positive, test_positive, test_negative,
            status, version, enabled, last_modified_source, updated_at
     FROM guard_rules
     WHERE rule_id = ANY($1::text[]) AND enabled = TRUE AND status = 'published'
     ORDER BY id ASC`,
    [ruleIds]
  );
  return result.rows.map(r => ({ ...toClientRule(r), _updated_at: r.updated_at }));
}

/**
 * 基于策略集合 + 规则内容计算 policy_version（16 hex）
 * 用于 Agent 判断是否需要重新拉规则
 */
function computePolicyDigest(effective: EffectivePolicyResult, rules: ReturnType<typeof toClientRule>[]): string {
  const digestSource = JSON.stringify({
    p: effective.policies.map(p => ({ id: p.policy_id, n: (p.rule_ids || []).length })),
    rules: rules.map((r: any) => ({
      id: r.id,
      e: r.engine,
      m: effective.rule_mode_map[r.id] || 'monitor',
      u: r._updated_at ? new Date(r._updated_at).getTime() : 0,  // 规则内容变了 updated_at 会变
    })),
    enforce: effective.has_enforce,
    sev: [...effective.block_severity].sort(),
  });
  return createHash('sha256').update(digestSource).digest('hex').slice(0, 16);
}

// ============================================================
// 标签系统（Phase B）
// ============================================================

/**
 * 根据 pod 元信息计算一组"系统标签"。不覆盖用户已设置的同 key。
 */
function computeSystemLabels(pod: {
  cluster_name?: string | null;
  namespace?: string | null;
  hostname?: string | null;
  pod_ip?: string | null;
  metadata?: Record<string, unknown> | null;
}): Record<string, string> {
  const labels: Record<string, string> = {};
  if (pod.cluster_name) labels.cluster = String(pod.cluster_name);
  if (pod.namespace) labels.env = String(pod.namespace);
  if (pod.hostname) labels.hostname = String(pod.hostname);
  // metadata 里可能有 os 信息
  const meta = pod.metadata || {};
  const platform = (meta as any).platform || (meta as any).os;
  if (platform) labels.os = String(platform).toLowerCase();
  return labels;
}

/**
 * 解析 label selector DSL 到 matcher 函数
 *
 * 支持两种格式：
 *   "label:env=prod,role=web"          - 所有 key=value 必须命中（AND）
 *   "label:env in (prod,staging)"      - env in 多值
 *   "label:env!=dev"                   - env 不等于
 *   "label:has:role"                   - 必须有 role 这个 key
 *   "label:!has:role"                  - 没有 role 这个 key
 *
 * 多条件用 `;` 或 `,` 分隔，按 AND。
 */
type LabelExpr =
  | { op: 'in'; key: string; values: string[] }
  | { op: 'notIn'; key: string; values: string[] }
  | { op: 'exists'; key: string }
  | { op: 'notExists'; key: string };

function parseLabelSelector(selector: string): LabelExpr[] {
  const src = selector.replace(/^label:/, '').trim();
  if (!src) return [];
  const exprs: LabelExpr[] = [];
  // 分隔符：`;` 或 `,`（但要考虑 in () 里面的 ,）
  // 简化做法：先按 `;` 分，如果没有 `;` 再尝试正则切分顶层 `,`
  const parts = src.includes(';') ? src.split(';') : splitTopLevel(src);
  for (const raw of parts) {
    const part = raw.trim();
    if (!part) continue;
    // has:xxx
    if (part.startsWith('has:')) {
      exprs.push({ op: 'exists', key: part.slice(4).trim() });
      continue;
    }
    if (part.startsWith('!has:')) {
      exprs.push({ op: 'notExists', key: part.slice(5).trim() });
      continue;
    }
    // key in (v1,v2)
    const inMatch = part.match(/^(\S+)\s+in\s*\(([^)]+)\)$/i);
    if (inMatch) {
      exprs.push({
        op: 'in',
        key: inMatch[1].trim(),
        values: inMatch[2].split(',').map(v => v.trim()).filter(Boolean),
      });
      continue;
    }
    // key notin (v1,v2)
    const notInMatch = part.match(/^(\S+)\s+notin\s*\(([^)]+)\)$/i);
    if (notInMatch) {
      exprs.push({
        op: 'notIn',
        key: notInMatch[1].trim(),
        values: notInMatch[2].split(',').map(v => v.trim()).filter(Boolean),
      });
      continue;
    }
    // key!=value
    const neqMatch = part.match(/^(\S+?)\s*!=\s*(.+)$/);
    if (neqMatch) {
      exprs.push({ op: 'notIn', key: neqMatch[1].trim(), values: [neqMatch[2].trim()] });
      continue;
    }
    // key=value
    const eqMatch = part.match(/^(\S+?)\s*=\s*(.+)$/);
    if (eqMatch) {
      exprs.push({ op: 'in', key: eqMatch[1].trim(), values: [eqMatch[2].trim()] });
      continue;
    }
    // 默认：视为 exists
    exprs.push({ op: 'exists', key: part });
  }
  return exprs;
}

function splitTopLevel(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of s) {
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    else if (ch === ',' && depth === 0) { out.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

function matchLabels(labels: Record<string, string>, exprs: LabelExpr[]): boolean {
  for (const e of exprs) {
    const v = labels[e.key];
    if (e.op === 'in') {
      if (v === undefined || !e.values.includes(v)) return false;
    } else if (e.op === 'notIn') {
      if (v !== undefined && e.values.includes(v)) return false;
    } else if (e.op === 'exists') {
      if (v === undefined) return false;
    } else if (e.op === 'notExists') {
      if (v !== undefined) return false;
    }
  }
  return true;
}

// PostgreSQL 连接池
const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: parseInt(process.env.DB_PORT || '5433'),
  database: process.env.DB_NAME || 'openclaw',
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD || '',
  max: 20,
  connectionTimeoutMillis: parseInt(process.env.DB_CONNECTION_TIMEOUT_MS || '5000', 10),
  idleTimeoutMillis: parseInt(process.env.DB_IDLE_TIMEOUT_MS || '30000', 10),
});

type PodHeartbeatInput = {
  agentId?: string | null;
  reportedPodId?: string | null;
  clusterName?: string | null;
  namespace?: string | null;
  podIp?: string | null;
  hostname?: string | null;
  metadata?: Record<string, unknown>;
};

async function upsertPodHeartbeat(input: PodHeartbeatInput): Promise<any> {
  const agentId = input.agentId || null;
  const reportedPodId = input.reportedPodId || null;
  const clusterName = input.clusterName || 'default';
  const namespace = input.namespace || 'default';
  const podIp = input.podIp || null;
  const hostname = input.hostname || null;
  const displayName = reportedPodId || hostname || agentId || 'unknown';
  const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;

  const updateSql = `
    UPDATE pods SET
      agent_id = COALESCE($1, agent_id),
      display_name = COALESCE($2, display_name),
      cluster_name = $3,
      namespace = $4,
      previous_pod_ip = CASE
        WHEN $5::VARCHAR IS NOT NULL AND pod_ip IS NOT NULL AND pod_ip <> $5 THEN pod_ip
        ELSE previous_pod_ip
      END,
      ip_changed_at = CASE
        WHEN $5::VARCHAR IS NOT NULL AND pod_ip IS NOT NULL AND pod_ip <> $5 THEN NOW()
        ELSE ip_changed_at
      END,
      pod_ip = COALESCE($5, pod_ip),
      hostname = COALESCE($6, hostname),
      metadata = COALESCE($7::JSONB, metadata),
      last_heartbeat = NOW()
    WHERE `;
  const updateParams = [agentId, displayName, clusterName, namespace, podIp, hostname, metadataJson];

  if (agentId) {
    const byAgent = await pool.query(
      `${updateSql} agent_id = $1 RETURNING *`,
      updateParams
    );
    if (byAgent.rows[0]) return byAgent.rows[0];

    if (reportedPodId) {
      const byLegacyPodId = await pool.query(
        `${updateSql} pod_id = $8 AND agent_id IS NULL RETURNING *`,
        [...updateParams, reportedPodId]
      );
      if (byLegacyPodId.rows[0]) return byLegacyPodId.rows[0];
    }
  } else if (reportedPodId) {
    const byPodId = await pool.query(
      `${updateSql} pod_id = $8 RETURNING *`,
      [...updateParams, reportedPodId]
    );
    if (byPodId.rows[0]) return byPodId.rows[0];
  }

  const stablePodId = agentId || reportedPodId;
  if (!stablePodId) return null;

  const insertResult = await pool.query(
    `INSERT INTO pods
       (pod_id, agent_id, display_name, cluster_name, namespace, pod_ip, hostname, metadata, last_heartbeat)
     VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8::JSONB, '{}'::JSONB), NOW())
     ON CONFLICT (pod_id)
     DO UPDATE SET
       agent_id = COALESCE(EXCLUDED.agent_id, pods.agent_id),
       display_name = COALESCE(EXCLUDED.display_name, pods.display_name),
       cluster_name = EXCLUDED.cluster_name,
       namespace = EXCLUDED.namespace,
       previous_pod_ip = CASE
         WHEN EXCLUDED.pod_ip IS NOT NULL AND pods.pod_ip IS NOT NULL AND pods.pod_ip <> EXCLUDED.pod_ip THEN pods.pod_ip
         ELSE pods.previous_pod_ip
       END,
       ip_changed_at = CASE
         WHEN EXCLUDED.pod_ip IS NOT NULL AND pods.pod_ip IS NOT NULL AND pods.pod_ip <> EXCLUDED.pod_ip THEN NOW()
         ELSE pods.ip_changed_at
       END,
       pod_ip = COALESCE(EXCLUDED.pod_ip, pods.pod_ip),
       hostname = COALESCE(EXCLUDED.hostname, pods.hostname),
       metadata = COALESCE(EXCLUDED.metadata, pods.metadata),
       last_heartbeat = NOW()
     RETURNING *`,
    [stablePodId, agentId, displayName, clusterName, namespace, podIp, hostname, metadataJson]
  );
  return insertResult.rows[0] || null;
}

// CORS
const configuredCorsOrigins = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map(origin => origin.trim())
  .filter(Boolean);
const allowedCorsOrigins = new Set([
  ...configuredCorsOrigins,
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  'http://localhost:3300',
  'http://127.0.0.1:3300',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
]);
await fastify.register(cors, {
  origin: (origin, cb) => {
    if (!origin || allowedCorsOrigins.has(origin)) {
      cb(null, true);
      return;
    }
    cb(null, false);
  },
});

fastify.setErrorHandler((error, _request, reply) => {
  if (error instanceof z.ZodError) {
    reply.code(400).send({ error: 'Invalid request body', details: error.issues });
    return;
  }
  reply.send(error);
});

fastify.addHook('onRequest', async (request, reply) => {
  if (request.method === 'OPTIONS') return;
  if (isReportingEndpoint(request.url)) return;
  if (isAgentDownloadEndpoint(request.url)) return;  // 下载 tgz 走 Agent token 鉴权，跳过 admin auth

  if (!isAuthConfigured()) {
    reply.code(503).send({ error: 'Platform authentication is not configured' });
    return;
  }

  if (isAuthorized(request.headers.authorization)) return;

  reply
    .code(401)
    .header('WWW-Authenticate', `Basic realm="${AUTH_REALM}", charset="UTF-8"`)
    .send({ error: 'Unauthorized' });
});

fastify.addHook('preHandler', async (request: any, reply) => {
  if (request.method === 'OPTIONS') return;

  // Agent tgz 下载：必须带 Agent token
  if (isAgentDownloadEndpoint(request.url)) {
    const ok = await authenticateTerminalRequest(request, reply);
    if (!ok) return reply;
    return;
  }

  if (!isReportingEndpoint(request.url) || isTerminalRegisterEndpoint(request.url)) return;

  const ok = await authenticateTerminalRequest(request, reply);
  if (!ok) return reply;
});

// 静态资源
await fastify.register(fastifyStatic, {
  root: path.join(__dirname, 'public'),
  prefix: '/web/',
  decorateReply: false,
});

// Agent releases 目录：存放可下载的 tgz 版本包
const AGENT_RELEASES_DIR = process.env.AGENT_RELEASES_DIR || path.join(__dirname, '..', 'releases');
if (!existsSync(AGENT_RELEASES_DIR)) {
  mkdirSync(AGENT_RELEASES_DIR, { recursive: true });
}
await fastify.register(fastifyStatic, {
  root: AGENT_RELEASES_DIR,
  prefix: '/agents/',
  decorateReply: false,
});

// multipart 上传（Agent tgz）
await fastify.register(fastifyMultipart, {
  limits: {
    fileSize: 100 * 1024 * 1024,  // 100 MB 上限
    files: 1,
  },
});

// Web UI 路由 - SPA fallback (所有 /web/* 路由返回 index.html)
fastify.setNotFoundHandler((request, reply) => {
  if (request.url.startsWith('/web')) {
    const html = readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf-8');
    reply.type('text/html').send(html);
  } else {
    reply.code(404).send({ error: 'Not Found', message: `Route ${request.method}:${request.url} not found` });
  }
});

// ── 根路由 ──
fastify.get('/', async (request, reply) => {
  return {
    name: 'Openclaw Security Platform API',
    version: '1.0.0',
    endpoints: {
      pods: 'GET /api/v1/platform/machines',
      threatOverview: 'GET /api/v1/platform/threat-overview',
      securityEvents: 'GET /api/v1/platform/security-events',
      uploadSecurityEvents: 'POST /api/v1/terminal/security-events',
      uploadGatewayAuthLogs: 'POST /api/v1/terminal/gateway-auth-logs',
      uploadTokenUsage: 'POST /api/v1/terminal/token-usage-logs',
      uploadToolCall: 'POST /api/v1/terminal/tool-call-logs',
    }
  };
});

// ── 数据上报 API（接收 Pod 上报）──

// 客户端注册接口（使用 Bootstrap Token）
fastify.post('/api/v1/terminal/register', async (request, reply) => {
  const bootstrapToken = (request.headers['x-enrollment-token'] || request.headers['x-bootstrap-token']) as string;
  const { pod_id, cluster_name, namespace, pod_ip, hostname, metadata } = request.body as any;

  if (!bootstrapToken) {
    await auditAuth('enrollment_failed', request, null, { reason: 'missing_enrollment_token' });
    return reply.code(401).send({ error: 'Missing enrollment token' });
  }

  const bootstrapTokenHash = hashTokenSecret(bootstrapToken);
  const tokenResult = await pool.query(
    `SELECT * FROM bootstrap_tokens
     WHERE token IN ($1, $2)
       AND revoked_at IS NULL
       AND (expires_at IS NULL OR expires_at > NOW())
       AND (max_uses = -1 OR used_count < max_uses)
       AND (locked_until IS NULL OR locked_until <= NOW())`,
    [bootstrapTokenHash, bootstrapToken]
  );

  if (tokenResult.rows.length === 0) {
    await pool.query(
      `UPDATE bootstrap_tokens SET
         failed_auth_count = failed_auth_count + 1,
         locked_until = CASE
           WHEN failed_auth_count + 1 >= $2 THEN NOW() + ($3 || ' seconds')::interval
           ELSE locked_until
         END
       WHERE token IN ($1, $2)`,
      [bootstrapTokenHash, bootstrapToken, AUTH_FAILURE_LIMIT, AUTH_LOCK_SECONDS]
    );
    await auditAuth('enrollment_failed', request, null, { reason: 'invalid_or_locked_enrollment_token' });
    return reply.code(401).send({ error: 'Invalid or expired enrollment token' });
  }

  const token = tokenResult.rows[0];

  const client_id = `cli_${randomBytes(16).toString('hex')}`;
  const client_secret = `sec_${randomBytes(32).toString('hex')}`;
  const client_secret_hash = hashTokenSecret(client_secret);
  const agent_token = buildAgentToken(client_id, client_secret);

  try {
    await pool.query(
      `INSERT INTO clients
       (client_id, client_secret_hash, pod_id, cluster_name, namespace, pod_ip, hostname, environment, metadata)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        client_id,
        client_secret_hash,
        pod_id,
        cluster_name,
        namespace,
        pod_ip || '',
        hostname || '',
        metadata?.environment || 'unknown',
        JSON.stringify(metadata || {})
      ]
    );

    await pool.query(
      'UPDATE bootstrap_tokens SET used_count = used_count + 1, failed_auth_count = 0, locked_until = NULL WHERE token = $1',
      [token.token]
    );

    await auditAuth('register', request, client_id, { pod_id, cluster_name, namespace });

    console.log(`[Auth] 客户端注册成功: ${client_id} (pod_id: ${pod_id})`);

    reply.send({
      client_id,
      agent_id: client_id,
      agent_token,
      registered_at: new Date().toISOString(),
    });
  } catch (error: any) {
    console.error('[Auth] 注册失败:', error);
    if (error.code === '23505') {  // 唯一约束冲突
      return reply.code(409).send({ error: 'Client already registered' });
    }
    throw error;
  }
});

// Pod 注册/心跳（向后兼容，已废弃）
const PodRegisterSchema = z.object({
  pod_id: z.string(),
  cluster_name: z.string(),
  namespace: z.string(),
  pod_ip: z.string().optional(),
  hostname: z.string().optional(),
  metadata: z.record(z.any()).optional(),
});

fastify.post('/api/v1/terminal/machine-register', async (request, reply) => {
  const pod = PodRegisterSchema.parse(request.body);
  const agentId = (request as any).clientAuth?.client_id || (request.body as any)?.agent_id || null;

  const row = await upsertPodHeartbeat({
    agentId,
    reportedPodId: pod.pod_id,
    clusterName: pod.cluster_name,
    namespace: pod.namespace,
    podIp: pod.pod_ip,
    hostname: pod.hostname,
    metadata: pod.metadata || {},
  });

  reply.send({ success: true, pod_id: row?.pod_id || pod.pod_id, agent_id: agentId });
});

// Pod 心跳
fastify.post('/api/v1/terminal/machine-heartbeat', async (request, reply) => {
  const { pod_id } = request.body as { pod_id: string };

  await pool.query(
    `UPDATE pods SET last_heartbeat = NOW() WHERE pod_id = $1`,
    [pod_id]
  );

  reply.send({ success: true });
});

// 安全事件上报
const SecurityEventSchema = z.object({
  event_id: z.string(),
  category: z.string(),
  sub_category: z.string(),
  sub_category_description: z.string(),
  threat_level: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  event_time: z.string(),
  recommendation: z.string(),
  event_info: z.string(),
  pod_id: z.string(),
  cluster_name: z.string(),
  namespace: z.string(),
  pod_ip: z.string().optional(),
});

fastify.post('/api/v1/terminal/security-events', async (request, reply) => {
  const { events } = request.body as { events: unknown[] };
  const batch = getBatch<unknown>(reply, events, 'events');
  if (!batch) return;

  const validEvents = batch.map(e => SecurityEventSchema.parse(e));

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    for (const event of validEvents) {
      await client.query(
        `INSERT INTO security_events
         (event_id, category, sub_category, sub_category_description, threat_level,
          event_time, recommendation, event_info, pod_id, cluster_name, namespace, pod_ip)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          event.event_id, event.category, event.sub_category,
          event.sub_category_description, event.threat_level,
          event.event_time, event.recommendation, event.event_info,
          event.pod_id, event.cluster_name, event.namespace, event.pod_ip,
        ]
      );
    }

    await client.query('COMMIT');
    reply.send({ success: true, inserted: validEvents.length });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// Gateway 认证日志上报
fastify.post('/api/v1/terminal/gateway-auth-logs', async (request, reply) => {
  const { logs } = request.body as { logs: any[] };
  const batch = getBatch<any>(reply, logs, 'logs');
  if (!batch) return;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    for (const log of batch) {
      await client.query(
        `INSERT INTO gateway_auth_logs
         (event_id, event_type, log_timestamp, conn_id, remote_ip, client,
          client_version, disconnect_code, disconnect_reason, auth_mode, auth_reason,
          user_agent, subsystem, log_level, runtime, runtime_version, hostname,
          log_file, raw_line, pod_id, cluster_name, namespace)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          log.event_id, log.event_type, log.log_timestamp, log.conn_id, log.remote_ip,
          log.client, log.client_version, log.disconnect_code, log.disconnect_reason,
          log.auth_mode, log.auth_reason, log.user_agent, log.subsystem, log.log_level,
          log.runtime, log.runtime_version, log.hostname, log.log_file, log.raw_line,
          log.pod_id, log.cluster_name, log.namespace,
        ]
      );
    }

    await client.query('COMMIT');
    reply.send({ success: true, inserted: batch.length });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// Token 使用量上报
fastify.post('/api/v1/terminal/token-usage-logs', async (request, reply) => {
  const { logs } = request.body as { logs: any[] };
  const batch = getBatch<any>(reply, logs, 'logs');
  if (!batch) return;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    for (const log of batch) {
      await client.query(
        `INSERT INTO token_usage
         (event_id, session_key, agent_id, model, input_tokens, output_tokens,
          total_tokens, cache_read_tokens, cache_write_tokens, event_time,
          extra_info, pod_id, cluster_name, namespace)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          log.event_id, log.session_key, log.agent_id, log.model,
          log.input_tokens, log.output_tokens, log.total_tokens,
          log.cache_read_tokens, log.cache_write_tokens, log.event_time,
          JSON.stringify(log.extra_info), log.pod_id, log.cluster_name, log.namespace,
        ]
      );
    }

    await client.query('COMMIT');
    reply.send({ success: true, inserted: batch.length });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// 工具调用日志上报
fastify.post('/api/v1/terminal/tool-call-logs', async (request, reply) => {
  const { logs } = request.body as { logs: any[] };
  const batch = getBatch<any>(reply, logs, 'logs');
  if (!batch) return;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    for (const log of batch) {
      await client.query(
        `INSERT INTO tool_call_logs
         (event_id, session_key, agent_id, run_id, tool_call_id, tool_name,
          params, result, is_success, error_message, duration_ms, event_time,
          action, pod_id, cluster_name, namespace)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          log.event_id, log.session_key, log.agent_id, log.run_id, log.tool_call_id,
          log.tool_name, JSON.stringify(log.params), JSON.stringify(log.result),
          log.is_success, log.error_message, log.duration_ms, log.event_time,
          log.action || 'allow', log.pod_id, log.cluster_name, log.namespace,
        ]
      );
    }

    await client.query('COMMIT');
    reply.send({ success: true, inserted: batch.length });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// 策略配置获取
fastify.get('/api/v1/terminal/policy', async (request, reply) => {
  reply.send({
    errCode: 200,
    errMsg: 'ok',
    data: {
      version: '1.1.0',
      skill_check_enabled: false,
      command_check_enabled: true,
      config_check_enabled: true,
      block_on_violation: false,
      heartbeat_interval: 30,
      extra_command_blacklist: [],
      skill_id_blacklist: [],
      llm_mode: null,
      llm_proxy: null,
      onboard_command: null,
    }
  });
});

fastify.post('/api/v1/terminal/policy', async (request, reply) => {
  reply.send({
    errCode: 200,
    errMsg: 'ok',
    data: {
      version: '1.1.0',
      skill_check_enabled: false,
      command_check_enabled: true,
      config_check_enabled: true,
      block_on_violation: false,
      heartbeat_interval: 30,
      extra_command_blacklist: [],
      skill_id_blacklist: [],
      llm_mode: null,
      llm_proxy: null,
      onboard_command: null,
    }
  });
});

// security-event-logs（原项目客户端调用的接口名）
fastify.post('/api/v1/terminal/security-event-logs', async (request, reply) => {
  const { logs } = request.body as { logs: any[] };
  const batch = getBatch<any>(reply, logs || [], 'logs');
  if (!batch) return;
  if (batch.length === 0) {
    return reply.send({ errCode: 200, errMsg: 'ok', data: { inserted: 0 } });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const log of batch) {
      await client.query(
        `INSERT INTO security_events
         (event_id, category, sub_category, sub_category_description, threat_level,
          event_time, recommendation, event_info, pod_id, cluster_name, namespace)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          log.event_id, log.category, log.sub_category,
          log.sub_category_description, log.threat_level,
          log.event_time, log.recommendation, log.event_info,
          log.pod_id || '', log.cluster_name || 'default', log.namespace || 'default',
        ]
      );
    }
    await client.query('COMMIT');
    reply.send({ errCode: 200, errMsg: 'ok', data: { inserted: batch.length } });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// violations（命令违规上报）
fastify.post('/api/v1/terminal/violations', async (request, reply) => {
  const { violations } = request.body as { violations: any[] };
  const batch = getBatch<any>(reply, violations || [], 'violations');
  if (!batch) return;
  if (batch.length === 0) {
    return reply.send({ errCode: 200, errMsg: 'ok', data: {} });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const v of batch) {
      const eventId = `vio_${Date.now()}_${randomBytes(6).toString('hex')}`;
      await client.query(
        `INSERT INTO security_events
         (event_id, category, sub_category, sub_category_description, threat_level,
          event_time, recommendation, event_info, pod_id, cluster_name, namespace)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          eventId, 'command_violation', v.reason || 'unknown',
          v.reason || 'unknown', v.level || 'high',
          v.occurred_at || new Date().toISOString(),
          '请立即终止该操作并排查原因',
          `危险命令: ${v.command}`,
          v.pod_id || '', v.cluster_name || 'default', v.namespace || 'default',
        ]
      );
    }
    await client.query('COMMIT');
    reply.send({ errCode: 200, errMsg: 'ok', data: {} });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// 命令安全事件上报（guard-client 专用接口）
fastify.post('/api/v1/terminal/command-events', async (request, reply) => {
  const { events } = request.body as { events: any[] };
  const authClient = (request as any).clientAuth;
  const batch = getBatch<any>(reply, events || [], 'events');
  if (!batch) return;
  if (batch.length === 0) {
    return reply.send({ success: true, inserted: 0 });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const e of batch) {
      await client.query(
        `INSERT INTO command_events
         (event_id, pod_id, cluster_name, namespace, command, tool_name, op_point,
          rule_id, severity, reason, category, action,
          decision_engine, confidence, llm_reasoning, llm_tokens,
          event_time, session_key, run_id, tool_call_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
         ON CONFLICT (event_id) DO NOTHING`,
        [
          e.event_id,
          authClient?.client_id || e.agent_id || e.pod_id || '',
          e.cluster_name || authClient?.cluster_name || 'default',
          e.namespace || authClient?.namespace || 'default',
          e.command,
          e.tool_name || 'exec',
          e.op_point || null,
          e.rule_id, e.severity, e.reason,
          e.category, e.action || 'allow',
          e.decision_engine || null,
          typeof e.confidence === 'number' ? e.confidence : null,
          e.llm_reasoning || null,
          e.llm_tokens ? JSON.stringify(e.llm_tokens) : null,
          e.event_time,
          e.session_key || null, e.run_id || null, e.tool_call_id || null,
        ]
      );
    }
    await client.query('COMMIT');
    reply.send({ success: true, inserted: batch.length });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
});

// 心跳接口（兼容原项目 + guard-client）
fastify.post('/api/v1/terminal/heartbeat', async (request, reply) => {
  const { plugin_version, pod_id, policy_version, cluster_name, namespace, pod_ip, hostname, agent_id } = request.body as any;
  const agentId = (request as any).clientAuth?.client_id || agent_id || null;
  const podMeta = await upsertPodHeartbeat({
    agentId,
    reportedPodId: pod_id,
    clusterName: cluster_name,
    namespace: namespace,
    podIp: pod_ip,
    hostname,
  }) || { pod_id: agentId || pod_id, agent_id: agentId, display_name: pod_id, cluster_name: cluster_name || 'default', namespace: namespace || 'default', labels: {} };

  // 合并系统标签到 DB（不覆盖用户已设置的 key）
  try {
    const sysLabels = computeSystemLabels({
      cluster_name: podMeta.cluster_name,
      namespace: podMeta.namespace,
      hostname: podMeta.hostname,
      pod_ip: podMeta.pod_ip,
      metadata: podMeta.metadata,
    });
    if (Object.keys(sysLabels).length > 0 && podMeta.pod_id) {
      // 使用 PostgreSQL || 运算符：现有 labels 优先，不覆盖已存在的 key
      await pool.query(
        `UPDATE pods SET labels = $2::jsonb || COALESCE(labels, '{}'::jsonb)
         WHERE pod_id = $1`,
        [podMeta.pod_id, JSON.stringify(sysLabels)]
      );
      // 同步更新 podMeta 用于后续策略计算
      (podMeta as any).labels = { ...sysLabels, ...(podMeta.labels || {}) };
    }
  } catch (err: any) {
    fastify.log.warn(`merge system labels failed: ${err.message}`);
  }

  // 用新的多策略合并逻辑（支持 label selector）
  const effective = await computeEffectivePolicy(podMeta);
  const rules = await loadRulesByIds(effective.merged_rule_ids);
  const currentDigest = computePolicyDigest(effective, rules);
  const changed = currentDigest !== policy_version;
  const appliesToThisPod = rules.length > 0 || effective.policies.length > 0 || effective.used_legacy_fallback;

  // 统计
  const ruleCount = rules.length;
  const ruleCountByOp = countRulesByOp(rules);

  if (podMeta?.pod_id) {
    await pool.query(
      `UPDATE pods SET
         guard_policy_version = $2,
         guard_policy_applied = $3,
         guard_policy_target_matched = $4,
         guard_policy_enabled = $5,
         guard_block_on_violation = $6,
         guard_block_severity = $7,
         guard_heartbeat_interval = $8,
         guard_rule_count = $9,
         guard_rule_count_by_op = $10,
         guard_plugin_version = $11,
         guard_last_policy_at = NOW()
       WHERE pod_id = $1`,
      [
        podMeta.pod_id,
        currentDigest,
        appliesToThisPod,
        appliesToThisPod,
        true,
        appliesToThisPod ? effective.has_enforce : false, // 兼容字段：是否有任何规则 enforce
        effective.block_severity,
        effective.heartbeat_interval,
        ruleCount,
        JSON.stringify(ruleCountByOp),
        plugin_version || null,
      ]
    );
  }

  // 计算升级指令：如果 pod 有 target_version，且当前 plugin_version 不同于 target_version，
  // 并且 agent_releases 中存在该版本，则下发升级指令
  let agentUpgrade: { target_version: string; download_url: string; sha256: string; urgency: string } | null = null;
  try {
    const targetResult = await pool.query<{ guard_target_version: string | null; guard_upgrade_status: string | null }>(
      `SELECT guard_target_version, guard_upgrade_status FROM pods WHERE pod_id = $1`,
      [podMeta?.pod_id]
    );
    const targetVersion = targetResult.rows[0]?.guard_target_version;

    if (targetVersion) {
      if (targetVersion === plugin_version) {
        // 新版 Agent 已生效：清除 target_version，标为 success
        await pool.query(
          `UPDATE pods SET
             guard_target_version = NULL,
             guard_upgrade_status = 'success',
             guard_upgrade_error = NULL,
             guard_upgrade_at = NOW()
           WHERE pod_id = $1`,
          [podMeta?.pod_id]
        );
      } else {
        // 版本不一致，需要继续推送升级指令
        // 但如果已经是 ready 状态（文件已就绪，只是等用户 restart），仍然下发指令
        // 这样 Agent 会通过 readPendingInstall 快速识别已完成 install，只上报 ready，不重复下载
        const releaseResult = await pool.query<{ version: string; tgz_filename: string; sha256: string }>(
          `SELECT version, tgz_filename, sha256 FROM agent_releases WHERE version = $1`,
          [targetVersion]
        );
        const release = releaseResult.rows[0];
        if (release) {
          agentUpgrade = {
            target_version: release.version,
            download_url: `/agents/${release.tgz_filename}`,
            sha256: release.sha256,
            urgency: 'normal',
          };
        }
      }
    }
  } catch (err: any) {
    fastify.log.warn(`计算升级指令失败 (pod ${podMeta?.pod_id}): ${err.message}`);
  }

  reply.send({
    errCode: 200,
    errMsg: 'ok',
    data: {
      policy_version: currentDigest,
      policy_changed: changed,
      force_refresh: false,
      heartbeat_interval: effective.heartbeat_interval,
      enabled: appliesToThisPod,
      target_scope: 'policies',
      // 新协议（Phase C）：
      // rule_mode_map: 每条规则的模式（monitor/enforce），Agent 按此判定
      // block_severity: enforce 模式下哪些级别会阻断（其他级别降级为 monitor）
      rule_mode_map: appliesToThisPod ? effective.rule_mode_map : {},
      block_severity: effective.block_severity,
      has_enforce: appliesToThisPod ? effective.has_enforce : false,
      // 规则数组本身（剥掉内部 _updated_at 字段）
      rules: changed ? rules.map(({ _updated_at, ...r }: any) => r) : [],
      agent_upgrade: agentUpgrade,
    }
  });
});

// ── 查询 API（供 Web UI 使用）──

const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low']);
const GuardTargetScopeSchema = z.enum(['all', 'pods', 'groups']);
const EnrollmentTokenCreateSchema = z.object({
  description: z.string().max(500).optional(),
  max_uses: z.number().int().min(1).max(100000).optional(),
  expires_in_hours: z.number().int().min(1).max(24 * 365).optional(),
});
const GuardPolicyUpdateSchema = z.object({
  block_on_violation: z.boolean().optional(),
  block_severity: z.array(SeveritySchema).min(1).optional(),
  heartbeat_interval: z.number().int().min(5).max(3600).optional(),
  enabled: z.boolean().optional(),
  target_scope: GuardTargetScopeSchema.optional(),
  target_pod_ids: z.array(z.string().min(1).max(255)).optional(),
  target_groups: z.array(z.string().min(1).max(511)).optional(),
});

const OpPointSchema = z.enum(['exec', 'write', 'edit']);
const EngineSchema = z.enum(['regex', 'keyword', 'ast', 'llm', 'hybrid', 'custom']);
const DecisionModeSchema = z.enum(['deterministic', 'probabilistic']);
const ExecutionModeSchema = z.enum(['sync', 'async']);
const RuleStatusSchema = z.enum(['draft', 'testing', 'published', 'deprecated']);

const GuardRuleCreateSchema = z.object({
  rule_id: z.string().min(3).max(128).regex(/^[a-zA-Z0-9_.:-]+$/),
  name: z.string().min(1).max(255),
  description: z.string().max(2000).nullable().optional(),
  category: z.string().min(1).max(64),
  tags: z.array(z.string().min(1).max(64)).max(32).optional(),
  severity: SeveritySchema,
  applies_to: z.array(OpPointSchema).min(1),
  engine: EngineSchema.optional().default('regex'),
  engine_config: z.record(z.any()).optional().default({}),
  decision_mode: DecisionModeSchema.optional().default('deterministic'),
  confidence_threshold: z.number().min(0).max(1).nullable().optional(),
  execution_mode: ExecutionModeSchema.optional().default('sync'),
  reason: z.string().min(1).max(2000),
  references: z.array(z.string().max(500)).max(20).optional(),
  false_positive: z.string().max(2000).nullable().optional(),
  test_positive: z.array(z.string().max(2000)).max(20).optional(),
  test_negative: z.array(z.string().max(2000)).max(20).optional(),
  status: RuleStatusSchema.optional().default('published'),
  enabled: z.boolean().optional().default(true),
});

const GuardRuleUpdateSchema = GuardRuleCreateSchema.partial().omit({ rule_id: true });

function validateEngineConfig(engine: string, engineConfig: Record<string, unknown>): void {
  if (engine === 'regex') {
    const pattern = engineConfig?.pattern;
    if (typeof pattern !== 'string' || !pattern) {
      throw new Error('engine_config.pattern is required for regex engine');
    }
    try {
      new RegExp(pattern, (engineConfig?.flags as string) || 'i');
    } catch (err: any) {
      throw new Error(`Invalid regex pattern: ${err.message}`);
    }
  } else if (engine === 'keyword') {
    const keywords = engineConfig?.keywords;
    if (!Array.isArray(keywords) || keywords.length === 0) {
      throw new Error('engine_config.keywords is required for keyword engine');
    }
  } else if (engine === 'llm' || engine === 'hybrid') {
    // 预留：LLM 引擎上线前只允许 draft 状态保存，防止用户误下发
    throw new Error(`Engine '${engine}' is reserved for future use`);
  }
}

fastify.get('/api/v1/platform/enrollment-tokens', async (_request, reply) => {
  const result = await pool.query(
    `SELECT description, cluster_name, namespace, max_uses, used_count, failed_auth_count,
            locked_until, expires_at, created_at, created_by,
            revoked_at, revoked_by,
            COALESCE(token_hint, left(token, 8) || '...' || right(token, 6)) AS token_hint
     FROM bootstrap_tokens
     ORDER BY created_at DESC
     LIMIT 200`
  );
  reply.send(result.rows);
});

// 注销 token（按 token_hint 定位）
fastify.post('/api/v1/platform/enrollment-tokens/:token_hint/revoke', async (request, reply) => {
  const { token_hint } = request.params as any;
  const actor = getRequestActor(request) || 'platform';
  const result = await pool.query(
    `UPDATE bootstrap_tokens
     SET revoked_at = NOW(), revoked_by = $2
     WHERE token_hint = $1 AND revoked_at IS NULL
     RETURNING token_hint, revoked_at`,
    [token_hint, actor]
  );
  if (result.rows.length === 0) {
    return reply.code(404).send({ error: 'token not found or already revoked' });
  }
  reply.send({ ok: true, ...result.rows[0] });
});

fastify.post('/api/v1/platform/enrollment-tokens', async (request, reply) => {
  const data = EnrollmentTokenCreateSchema.parse(request.body || {});
  const token = `enr_${randomBytes(32).toString('base64url')}`;
  const tokenHash = hashTokenSecret(token);
  const hint = tokenHint(token);
  const expiresAt = data.expires_in_hours
    ? new Date(Date.now() + data.expires_in_hours * 60 * 60 * 1000)
    : null;

  await pool.query(
    `INSERT INTO bootstrap_tokens
       (token, token_hint, description, max_uses, expires_at, created_by)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      tokenHash,
      hint,
      data.description || null,
      data.max_uses || 1,
      expiresAt,
      'platform',
    ]
  );

  reply.code(201).send({
    token,
    description: data.description || null,
    max_uses: data.max_uses || 1,
    token_hint: hint,
    expires_at: expiresAt?.toISOString() || null,
  });
});

// 当前下发策略
fastify.get('/api/v1/platform/guard-policy', async (_request, reply) => {
  const result = await pool.query(
    `SELECT policy_version, block_on_violation, block_severity, heartbeat_interval, enabled,
            target_scope, target_pod_ids, target_groups, updated_at
     FROM guard_policy WHERE id = 1`
  );
  reply.send(result.rows[0] || null);
});

fastify.get('/api/v1/platform/guard-policy/effective', async (request, reply) => {
  const { pod_id, agent_id } = request.query as any;
  const identity = agent_id || pod_id;
  if (!identity) {
    return reply.code(400).send({ error: 'agent_id or pod_id is required' });
  }

  const podResult = await pool.query(
    `SELECT pod_id, agent_id, display_name, cluster_name, namespace, pod_ip, previous_pod_ip, ip_changed_at, hostname, labels, metadata
     FROM pods
     WHERE agent_id = $1 OR pod_id = $1`,
    [identity]
  );
  const pod = podResult.rows[0];
  if (!pod) {
    return reply.code(404).send({ error: 'Pod not found' });
  }

  const effective = await computeEffectivePolicy(pod);
  const rules = await loadRulesByIds(effective.merged_rule_ids);
  const digest = computePolicyDigest(effective, rules);
  const applied = rules.length > 0 || effective.policies.length > 0 || effective.used_legacy_fallback;

  reply.send({
    pod_id: pod.pod_id,
    agent_id: pod.agent_id,
    display_name: pod.display_name,
    cluster_name: pod.cluster_name,
    namespace: pod.namespace,
    pod_ip: pod.pod_ip,
    previous_pod_ip: pod.previous_pod_ip,
    ip_changed_at: pod.ip_changed_at,
    hostname: pod.hostname,
    policy_version: digest,
    rule_digest: digest,
    policy_enabled: true,
    applied,
    has_enforce: applied ? effective.has_enforce : false,
    rule_mode_map: effective.rule_mode_map,
    block_severity: effective.block_severity,
    heartbeat_interval: effective.heartbeat_interval,
    policies: effective.policies.map(p => ({
      policy_id: p.policy_id,
      name: p.name,
      description: p.description,
      rule_count: (p.rule_ids || []).length,
      default_mode: p.default_mode,
      rule_overrides: p.rule_overrides,
      is_builtin: p.is_builtin,
    })),
    used_legacy_fallback: effective.used_legacy_fallback,
    rules: rules.map(({ _updated_at, ...r }: any) => r),
    rule_count: rules.length,
    rule_count_by_op: countRulesByOp(rules),
  });
});

fastify.put('/api/v1/platform/guard-policy', async (request, reply) => {
  const data = GuardPolicyUpdateSchema.parse(request.body);
  const targetScope = data.target_scope;
  const targetPodIds = data.target_pod_ids ? normalizeStringArray(data.target_pod_ids) : undefined;
  const targetGroups = data.target_groups ? normalizeStringArray(data.target_groups) : undefined;
  const version = nextPolicyVersion();
  const result = await pool.query(
    `INSERT INTO guard_policy
       (id, policy_version, block_on_violation, block_severity, heartbeat_interval, enabled,
        target_scope, target_pod_ids, target_groups, updated_at)
     VALUES
       (1, $1, COALESCE($2, false), COALESCE($3, ARRAY['critical']::TEXT[]), COALESCE($4, 30), COALESCE($5, true),
        COALESCE($6, 'all'), COALESCE($7, ARRAY[]::TEXT[]), COALESCE($8, ARRAY[]::TEXT[]), NOW())
     ON CONFLICT (id)
     DO UPDATE SET
       policy_version = EXCLUDED.policy_version,
       block_on_violation = COALESCE($2, guard_policy.block_on_violation),
       block_severity = COALESCE($3, guard_policy.block_severity),
       heartbeat_interval = COALESCE($4, guard_policy.heartbeat_interval),
       enabled = COALESCE($5, guard_policy.enabled),
       target_scope = COALESCE($6, guard_policy.target_scope),
       target_pod_ids = COALESCE($7, guard_policy.target_pod_ids),
       target_groups = COALESCE($8, guard_policy.target_groups),
       updated_at = NOW()
     RETURNING policy_version, block_on_violation, block_severity, heartbeat_interval, enabled,
               target_scope, target_pod_ids, target_groups, updated_at`,
    [
      version,
      data.block_on_violation ?? null,
      data.block_severity ?? null,
      data.heartbeat_interval ?? null,
      data.enabled ?? null,
      targetScope ?? null,
      targetPodIds ?? null,
      targetGroups ?? null,
    ]
  );
  reply.send(result.rows[0]);
});

fastify.get('/api/v1/platform/guard-targets', async (_request, reply) => {
  const podsResult = await pool.query(
    `SELECT pod_id, agent_id, display_name, cluster_name, namespace, pod_ip, previous_pod_ip, ip_changed_at, hostname, last_heartbeat
     FROM pods
     ORDER BY cluster_name ASC, namespace ASC, COALESCE(display_name, pod_id) ASC`
  );
  const groups = Array.from(
    new Map(
      podsResult.rows.map(row => [
        targetGroupKey(row.cluster_name, row.namespace),
        {
          key: targetGroupKey(row.cluster_name, row.namespace),
          cluster_name: row.cluster_name || 'default',
          namespace: row.namespace || 'default',
        },
      ])
    ).values()
  );
  reply.send({ pods: podsResult.rows, groups });
});

// ============================================================
// 策略管理 API（Phase A - 规则集 + 多对多绑定）
// ============================================================

const PolicyModeSchema = z.enum(['monitor', 'enforce']);

const GuardPolicyCreateSchema = z.object({
  policy_id: z.string().min(1).max(128).regex(/^[a-zA-Z0-9_.:-]+$/),
  name: z.string().min(1).max(255),
  description: z.string().max(2000).nullable().optional(),
  rule_ids: z.array(z.string().min(1).max(128)).optional().default([]),
  default_mode: PolicyModeSchema.optional().default('monitor'),
  rule_overrides: z.record(PolicyModeSchema).optional().default({}),
  block_severity: z.array(SeveritySchema).min(1).optional().default(['critical']),
  heartbeat_interval: z.number().int().min(5).max(3600).optional().default(30),
  enabled: z.boolean().optional().default(true),
});

const GuardPolicyPatchSchema = GuardPolicyCreateSchema.partial().omit({ policy_id: true });

const GuardPolicyBindingSchema = z.object({
  target_type: z.enum(['all', 'machine', 'group']),
  target_value: z.string().max(255).nullable().optional(),
});

function mapPolicyRow(row: any) {
  return {
    policy_id: row.policy_id,
    name: row.name,
    description: row.description,
    rule_ids: row.rule_ids || [],
    rule_count: (row.rule_ids || []).length,
    default_mode: row.default_mode || 'monitor',
    rule_overrides: row.rule_overrides || {},
    block_severity: row.block_severity || ['critical'],
    heartbeat_interval: row.heartbeat_interval,
    enabled: row.enabled,
    is_builtin: row.is_builtin,
    created_at: row.created_at,
    updated_at: row.updated_at,
    bindings_count: Number(row.bindings_count || 0),
  };
}

// 策略列表
fastify.get('/api/v1/platform/guard-policies', async (_request, reply) => {
  const result = await pool.query(
    `SELECT p.*,
            COALESCE((SELECT COUNT(*) FROM guard_policy_bindings b WHERE b.policy_id = p.policy_id), 0) AS bindings_count
     FROM guard_policies p
     ORDER BY p.is_builtin DESC, p.created_at ASC`
  );
  reply.send(result.rows.map(mapPolicyRow));
});

// 全量绑定（UI 计算每台机器命中哪些策略用）
fastify.get('/api/v1/platform/guard-policy-bindings', async (_request, reply) => {
  const result = await pool.query(
    `SELECT b.id, b.policy_id, b.target_type, b.target_value, b.created_at,
            p.name AS policy_name, p.enabled AS policy_enabled, p.is_builtin,
            p.default_mode, p.rule_overrides, p.block_severity, p.rule_ids
     FROM guard_policy_bindings b
     JOIN guard_policies p ON p.policy_id = b.policy_id
     ORDER BY p.is_builtin DESC, b.policy_id ASC, b.id ASC`
  );
  reply.send(result.rows);
});

// 单条策略（含绑定）
fastify.get('/api/v1/platform/guard-policies/:policy_id', async (request, reply) => {
  const { policy_id } = request.params as any;
  const policyResult = await pool.query(
    `SELECT p.*,
            COALESCE((SELECT COUNT(*) FROM guard_policy_bindings b WHERE b.policy_id = p.policy_id), 0) AS bindings_count
     FROM guard_policies p
     WHERE p.policy_id = $1`,
    [policy_id]
  );
  if (policyResult.rows.length === 0) return reply.code(404).send({ error: 'policy not found' });
  const bindings = await pool.query(
    `SELECT id, target_type, target_value, created_at FROM guard_policy_bindings
     WHERE policy_id = $1 ORDER BY id ASC`,
    [policy_id]
  );
  reply.send({ ...mapPolicyRow(policyResult.rows[0]), bindings: bindings.rows });
});

// 创建策略
fastify.post('/api/v1/platform/guard-policies', async (request, reply) => {
  const data = GuardPolicyCreateSchema.parse(request.body);
  const actor = getRequestActor(request) || 'platform';
  try {
    const result = await pool.query(
      `INSERT INTO guard_policies
         (policy_id, name, description, rule_ids, default_mode, rule_overrides,
          block_severity, heartbeat_interval, enabled, created_by, updated_by)
       VALUES ($1, $2, $3, $4::text[], $5, $6::jsonb, $7::text[], $8, $9, $10, $10)
       RETURNING *`,
      [
        data.policy_id, data.name, data.description || null, data.rule_ids,
        data.default_mode, JSON.stringify(data.rule_overrides || {}),
        data.block_severity, data.heartbeat_interval, data.enabled, actor,
      ]
    );
    reply.code(201).send(mapPolicyRow({ ...result.rows[0], bindings_count: 0 }));
  } catch (err: any) {
    if (err.code === '23505') {
      return reply.code(409).send({ error: `policy_id ${data.policy_id} already exists` });
    }
    throw err;
  }
});

// 更新策略
fastify.put('/api/v1/platform/guard-policies/:policy_id', async (request, reply) => {
  const { policy_id } = request.params as any;
  const data = GuardPolicyPatchSchema.parse(request.body);
  const actor = getRequestActor(request) || 'platform';
  const result = await pool.query(
    `UPDATE guard_policies SET
       name               = COALESCE($2, name),
       description        = COALESCE($3, description),
       rule_ids           = COALESCE($4::text[], rule_ids),
       default_mode       = COALESCE($5, default_mode),
       rule_overrides     = COALESCE($6::jsonb, rule_overrides),
       block_severity     = COALESCE($7::text[], block_severity),
       heartbeat_interval = COALESCE($8, heartbeat_interval),
       enabled            = COALESCE($9, enabled),
       updated_by         = $10,
       updated_at         = NOW()
     WHERE policy_id = $1
     RETURNING *`,
    [
      policy_id,
      data.name ?? null,
      data.description ?? null,
      data.rule_ids ?? null,
      data.default_mode ?? null,
      data.rule_overrides ? JSON.stringify(data.rule_overrides) : null,
      data.block_severity ?? null,
      data.heartbeat_interval ?? null,
      data.enabled ?? null,
      actor,
    ]
  );
  if (result.rows.length === 0) return reply.code(404).send({ error: 'policy not found' });
  const bindingsCount = await pool.query(
    `SELECT COUNT(*)::int AS c FROM guard_policy_bindings WHERE policy_id = $1`,
    [policy_id]
  );
  reply.send(mapPolicyRow({ ...result.rows[0], bindings_count: bindingsCount.rows[0].c }));
});

// 删除策略（内置策略也允许删除）
fastify.delete('/api/v1/platform/guard-policies/:policy_id', async (request, reply) => {
  const { policy_id } = request.params as any;
  const check = await pool.query(`SELECT is_builtin FROM guard_policies WHERE policy_id = $1`, [policy_id]);
  if (check.rows.length === 0) return reply.code(404).send({ error: 'policy not found' });
  await pool.query(`DELETE FROM guard_policies WHERE policy_id = $1`, [policy_id]);
  reply.send({ ok: true });
});

// 获取策略绑定列表
fastify.get('/api/v1/platform/guard-policies/:policy_id/bindings', async (request, reply) => {
  const { policy_id } = request.params as any;
  const result = await pool.query(
    `SELECT id, target_type, target_value, created_at, created_by FROM guard_policy_bindings
     WHERE policy_id = $1 ORDER BY id ASC`,
    [policy_id]
  );
  reply.send(result.rows);
});

// 替换策略绑定（批量覆盖）
fastify.put('/api/v1/platform/guard-policies/:policy_id/bindings', async (request, reply) => {
  const { policy_id } = request.params as any;
  const bindings = z.array(GuardPolicyBindingSchema).parse(request.body);
  const actor = getRequestActor(request) || 'platform';
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const exists = await client.query(`SELECT 1 FROM guard_policies WHERE policy_id = $1`, [policy_id]);
    if (exists.rows.length === 0) {
      await client.query('ROLLBACK');
      return reply.code(404).send({ error: 'policy not found' });
    }
    await client.query(`DELETE FROM guard_policy_bindings WHERE policy_id = $1`, [policy_id]);
    for (const b of bindings) {
      const tv = b.target_type === 'all' ? null : (b.target_value || null);
      await client.query(
        `INSERT INTO guard_policy_bindings (policy_id, target_type, target_value, created_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (policy_id, target_type, target_value) DO NOTHING`,
        [policy_id, b.target_type, tv, actor]
      );
    }
    await client.query('COMMIT');
    const result = await client.query(
      `SELECT id, target_type, target_value, created_at, created_by FROM guard_policy_bindings
       WHERE policy_id = $1 ORDER BY id ASC`,
      [policy_id]
    );
    reply.send({ policy_id, bindings: result.rows, count: result.rows.length });
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
});

// 追加一条绑定
fastify.post('/api/v1/platform/guard-policies/:policy_id/bindings', async (request, reply) => {
  const { policy_id } = request.params as any;
  const b = GuardPolicyBindingSchema.parse(request.body);
  const actor = getRequestActor(request) || 'platform';
  const tv = b.target_type === 'all' ? null : (b.target_value || null);
  try {
    const result = await pool.query(
      `INSERT INTO guard_policy_bindings (policy_id, target_type, target_value, created_by)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (policy_id, target_type, target_value) DO NOTHING
       RETURNING id, target_type, target_value, created_at, created_by`,
      [policy_id, b.target_type, tv, actor]
    );
    if (result.rows.length === 0) return reply.code(409).send({ error: 'binding already exists' });
    reply.code(201).send(result.rows[0]);
  } catch (err: any) {
    if (err.code === '23503') return reply.code(404).send({ error: 'policy not found' });
    throw err;
  }
});

// 删除一条绑定
fastify.delete('/api/v1/platform/guard-policies/:policy_id/bindings/:binding_id', async (request, reply) => {
  const { policy_id, binding_id } = request.params as any;
  const id = parseInt(binding_id, 10);
  if (!Number.isFinite(id)) return reply.code(400).send({ error: 'invalid binding_id' });
  const result = await pool.query(
    `DELETE FROM guard_policy_bindings WHERE policy_id = $1 AND id = $2 RETURNING id`,
    [policy_id, id]
  );
  if (result.rows.length === 0) return reply.code(404).send({ error: 'binding not found' });
  reply.send({ ok: true });
});

// 查询某机器生效的策略列表（UI 机器详情展示用）
fastify.get('/api/v1/platform/machines/:pod_id/effective-policies', async (request, reply) => {
  const { pod_id } = request.params as any;
  const podResult = await pool.query(
    `SELECT pod_id, agent_id, display_name, cluster_name, namespace, labels, hostname, metadata FROM pods
     WHERE pod_id = $1 OR agent_id = $1`,
    [pod_id]
  );
  if (podResult.rows.length === 0) return reply.code(404).send({ error: 'pod not found' });
  const pod = podResult.rows[0];
  const effective = await computeEffectivePolicy(pod);
  const rules = await loadRulesByIds(effective.merged_rule_ids);
  reply.send({
    pod_id: pod.pod_id,
    agent_id: pod.agent_id,
    display_name: pod.display_name,
    labels: pod.labels || {},
    policies: effective.policies,
    merged_rule_count: rules.length,
    rule_count_by_op: countRulesByOp(rules),
    rule_mode_map: effective.rule_mode_map,
    has_enforce: effective.has_enforce,
    block_severity: effective.block_severity,
    heartbeat_interval: effective.heartbeat_interval,
    used_legacy_fallback: effective.used_legacy_fallback,
  });
});

// ============================================================
// 标签管理（Phase B）
// ============================================================

const LabelKeyRegex = /^[a-z][a-z0-9_.\-]{0,62}$/;

function validateLabels(labels: Record<string, string>): void {
  for (const [k, v] of Object.entries(labels)) {
    if (!LabelKeyRegex.test(k)) {
      throw new Error(`invalid label key "${k}": must match ^[a-z][a-z0-9_.-]{0,62}$`);
    }
    if (typeof v !== 'string' || v.length > 255) {
      throw new Error(`invalid label value for "${k}": must be string up to 255 chars`);
    }
  }
}

// 获取机器的标签（分"系统"和"用户"，但 DB 里其实混着存）
fastify.get('/api/v1/platform/machines/:pod_id/labels', async (request, reply) => {
  const { pod_id } = request.params as any;
  const result = await pool.query(
    `SELECT labels, cluster_name, namespace, hostname, metadata FROM pods
     WHERE pod_id = $1 OR agent_id = $1`,
    [pod_id]
  );
  if (result.rows.length === 0) return reply.code(404).send({ error: 'pod not found' });
  const row = result.rows[0];
  const sys = computeSystemLabels(row);
  const stored = (row.labels || {}) as Record<string, string>;
  // 区分：系统 = computeSystemLabels 返回的 key；用户 = 其余
  const user: Record<string, string> = {};
  for (const [k, v] of Object.entries(stored)) {
    if (!(k in sys)) user[k] = v;
  }
  reply.send({ labels: stored, system_labels: sys, user_labels: user });
});

// 替换机器的所有用户标签（系统 key 自动保留/覆盖）
fastify.put('/api/v1/platform/machines/:pod_id/labels', async (request, reply) => {
  const { pod_id } = request.params as any;
  const body = request.body as { labels?: Record<string, string> };
  const userLabels = body?.labels || {};
  try {
    validateLabels(userLabels);
  } catch (err: any) {
    return reply.code(400).send({ error: err.message });
  }
  const podResult = await pool.query(
    `SELECT pod_id, cluster_name, namespace, hostname, metadata FROM pods
     WHERE pod_id = $1 OR agent_id = $1`,
    [pod_id]
  );
  if (podResult.rows.length === 0) return reply.code(404).send({ error: 'pod not found' });
  const row = podResult.rows[0];
  // 合并：系统 + 用户（用户优先）
  const merged = { ...computeSystemLabels(row), ...userLabels };
  await pool.query(
    `UPDATE pods SET labels = $2::jsonb WHERE pod_id = $1`,
    [row.pod_id, JSON.stringify(merged)]
  );
  reply.send({ ok: true, labels: merged });
});

// 批量打标签：为多个 pod 追加/更新 labels（不会删除已有的 key）
fastify.post('/api/v1/platform/machines/labels/bulk', async (request, reply) => {
  const body = request.body as { pod_ids?: string[]; labels?: Record<string, string>; mode?: 'merge' | 'replace' };
  const podIds = Array.isArray(body?.pod_ids) ? body.pod_ids : [];
  const patchLabels = body?.labels || {};
  const mode = body?.mode || 'merge';
  if (podIds.length === 0) return reply.code(400).send({ error: 'pod_ids is required' });
  try {
    validateLabels(patchLabels);
  } catch (err: any) {
    return reply.code(400).send({ error: err.message });
  }
  let affected = 0;
  if (mode === 'replace') {
    const r = await pool.query(
      `UPDATE pods SET labels = $2::jsonb
       WHERE pod_id = ANY($1::text[]) OR agent_id = ANY($1::text[])`,
      [podIds, JSON.stringify(patchLabels)]
    );
    affected = r.rowCount || 0;
  } else {
    // merge：新标签覆盖旧同名 key，其余保留
    const r = await pool.query(
      `UPDATE pods SET labels = COALESCE(labels, '{}'::jsonb) || $2::jsonb
       WHERE pod_id = ANY($1::text[]) OR agent_id = ANY($1::text[])`,
      [podIds, JSON.stringify(patchLabels)]
    );
    affected = r.rowCount || 0;
  }
  reply.send({ ok: true, affected });
});

// Label selector preview：传 selector 字符串，返回命中的机器列表
fastify.post('/api/v1/platform/label-selector/preview', async (request, reply) => {
  const body = request.body as { selector?: string };
  const selector = (body?.selector || '').trim();
  if (!selector) return reply.send({ selector, matched: [], total: 0 });
  const exprs = parseLabelSelector(selector);
  const podsResult = await pool.query(
    `SELECT pod_id, agent_id, display_name, cluster_name, namespace, hostname, metadata, labels, last_heartbeat
     FROM pods`
  );
  const matched: any[] = [];
  for (const row of podsResult.rows) {
    const labels = { ...computeSystemLabels(row), ...(row.labels || {}) };
    if (matchLabels(labels, exprs)) {
      matched.push({
        pod_id: row.pod_id,
        agent_id: row.agent_id,
        display_name: row.display_name,
        cluster_name: row.cluster_name,
        namespace: row.namespace,
        labels,
        last_heartbeat: row.last_heartbeat,
      });
    }
  }
  reply.send({ selector, exprs, matched, total: matched.length });
});

// 删除机器（仅允许删除离线 > 5min 的机器，或带 force=1 参数）
fastify.delete('/api/v1/platform/machines/:pod_id', async (request, reply) => {
  const { pod_id } = request.params as any;
  const { force } = request.query as any;
  const check = await pool.query(
    `SELECT pod_id, last_heartbeat,
            EXTRACT(EPOCH FROM (NOW() - last_heartbeat)) AS seconds_since_heartbeat
     FROM pods WHERE pod_id = $1`,
    [pod_id]
  );
  if (check.rows.length === 0) return reply.code(404).send({ error: 'pod not found' });
  const secondsSince = Number(check.rows[0].seconds_since_heartbeat);
  if (!force && secondsSince < 300) {
    return reply.code(400).send({
      error: 'pod is still active (heartbeat < 5 min). pass ?force=1 to delete anyway.',
      seconds_since_heartbeat: secondsSince,
    });
  }
  await pool.query(`DELETE FROM pods WHERE pod_id = $1`, [pod_id]);
  reply.send({ ok: true, pod_id });
});

// 规则分类字典
fastify.get('/api/v1/platform/guard-rule-categories', async (_request, reply) => {
  const result = await pool.query(
    `SELECT code, name, parent_code, description, sort_order
     FROM guard_rule_categories
     ORDER BY sort_order ASC, code ASC`
  );
  reply.send(result.rows);
});

// 规则管理 API：变更后自动 bump policy_version，client 下次 heartbeat 拉取。
fastify.get('/api/v1/platform/guard-rules', async (request, reply) => {
  const { op, engine, last_modified_source, status, enabled, category, keyword } = request.query as any;
  const params: any[] = [];
  let query = `SELECT id, rule_id, name, description, category, tags, severity, applies_to,
                      engine, engine_config, decision_mode, confidence_threshold, execution_mode,
                      reason, "references", false_positive, test_positive, test_negative,
                      status, version, enabled, last_modified_source, last_modified_by,
                      created_at, updated_at
               FROM guard_rules WHERE 1=1`;
  if (op) {
    params.push(op);
    query += ` AND $${params.length} = ANY(applies_to)`;
  }
  if (engine) {
    params.push(engine);
    query += ` AND engine = $${params.length}`;
  }
  if (last_modified_source) {
    params.push(last_modified_source);
    query += ` AND last_modified_source = $${params.length}`;
  }
  if (status) {
    params.push(status);
    query += ` AND status = $${params.length}`;
  }
  if (enabled !== undefined) {
    params.push(enabled === 'true' || enabled === true);
    query += ` AND enabled = $${params.length}`;
  }
  if (category) {
    params.push(category);
    query += ` AND category = $${params.length}`;
  }
  if (keyword) {
    params.push(`%${keyword}%`);
    query += ` AND (rule_id ILIKE $${params.length} OR name ILIKE $${params.length} OR reason ILIKE $${params.length})`;
  }
  query += ' ORDER BY enabled DESC, id ASC';
  const result = await pool.query(query, params);
  reply.send(result.rows);
});

fastify.post('/api/v1/platform/guard-rules', async (request, reply) => {
  const data = GuardRuleCreateSchema.parse(request.body);
  try {
    validateEngineConfig(data.engine, data.engine_config);
  } catch (err: any) {
    return reply.code(400).send({ error: err.message });
  }

  const source = getRequestSource(request);
  const actor = getRequestActor(request);

  try {
    const result = await pool.query(
      `INSERT INTO guard_rules
         (rule_id, name, description, category, tags, severity, applies_to,
          engine, engine_config, decision_mode, confidence_threshold, execution_mode,
          reason, "references", false_positive, test_positive, test_negative,
          status, enabled, last_modified_source, last_modified_by, version)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,1)
       RETURNING *`,
      [
        data.rule_id,
        data.name,
        data.description ?? null,
        data.category,
        data.tags ?? [],
        data.severity,
        data.applies_to,
        data.engine,
        JSON.stringify(data.engine_config ?? {}),
        data.decision_mode,
        data.confidence_threshold ?? null,
        data.execution_mode,
        data.reason,
        data.references ?? [],
        data.false_positive ?? null,
        data.test_positive ?? [],
        data.test_negative ?? [],
        data.status,
        data.enabled,
        source,
        actor || null,
      ]
    );
    const policy_version = await bumpPolicyVersion();
    reply.code(201).send({ rule: result.rows[0], policy_version });
  } catch (err: any) {
    if (err?.code === '23505') {
      return reply.code(409).send({ error: 'rule_id already exists' });
    }
    throw err;
  }
});

fastify.put('/api/v1/platform/guard-rules/:id', async (request, reply) => {
  const { id } = request.params as any;
  const data = GuardRuleUpdateSchema.parse(request.body);

  const current = await pool.query<GuardRuleRow>('SELECT * FROM guard_rules WHERE id = $1', [id]);
  if (current.rows.length === 0) {
    return reply.code(404).send({ error: 'Rule not found' });
  }
  const merged = {
    name: data.name ?? current.rows[0].name,
    description: data.description ?? current.rows[0].description,
    category: data.category ?? current.rows[0].category,
    tags: data.tags ?? current.rows[0].tags,
    severity: data.severity ?? current.rows[0].severity,
    applies_to: data.applies_to ?? current.rows[0].applies_to,
    engine: data.engine ?? current.rows[0].engine,
    engine_config: data.engine_config ?? current.rows[0].engine_config,
    decision_mode: data.decision_mode ?? current.rows[0].decision_mode,
    confidence_threshold: data.confidence_threshold !== undefined ? data.confidence_threshold : current.rows[0].confidence_threshold,
    execution_mode: data.execution_mode ?? current.rows[0].execution_mode,
    reason: data.reason ?? current.rows[0].reason,
    references: data.references ?? current.rows[0].references,
    false_positive: data.false_positive !== undefined ? data.false_positive : current.rows[0].false_positive,
    test_positive: data.test_positive ?? current.rows[0].test_positive,
    test_negative: data.test_negative ?? current.rows[0].test_negative,
    status: data.status ?? current.rows[0].status,
    enabled: data.enabled ?? current.rows[0].enabled,
  };

  try {
    validateEngineConfig(merged.engine, merged.engine_config as Record<string, unknown>);
  } catch (err: any) {
    return reply.code(400).send({ error: err.message });
  }

  const result = await pool.query(
    `UPDATE guard_rules SET
       name = $2, description = $3, category = $4, tags = $5, severity = $6, applies_to = $7,
       engine = $8, engine_config = $9, decision_mode = $10, confidence_threshold = $11, execution_mode = $12,
       reason = $13, "references" = $14, false_positive = $15, test_positive = $16, test_negative = $17,
       status = $18, enabled = $19, last_modified_source = $20, last_modified_by = $21,
       version = version + 1, updated_at = NOW()
     WHERE id = $1
     RETURNING *`,
    [
      id,
      merged.name, merged.description, merged.category, merged.tags, merged.severity, merged.applies_to,
      merged.engine, JSON.stringify(merged.engine_config || {}), merged.decision_mode, merged.confidence_threshold, merged.execution_mode,
      merged.reason, merged.references, merged.false_positive, merged.test_positive, merged.test_negative,
      merged.status, merged.enabled,
      getRequestSource(request), getRequestActor(request) || null,
    ]
  );
  const policy_version = await bumpPolicyVersion();
  reply.send({ rule: result.rows[0], policy_version });
});

fastify.delete('/api/v1/platform/guard-rules/:id', async (request, reply) => {
  const { id } = request.params as any;
  const result = await pool.query('DELETE FROM guard_rules WHERE id = $1 RETURNING *', [id]);
  if (result.rows.length === 0) {
    return reply.code(404).send({ error: 'Rule not found' });
  }
  const policy_version = await bumpPolicyVersion();
  reply.send({ deleted: result.rows[0], policy_version });
});

/**
 * 只校验规则，不持久化。YAML sync 和 AI 工具用来预检。
 */
fastify.post('/api/v1/platform/guard-rules/validate', async (request, reply) => {
  const body = request.body as any;
  const rules = Array.isArray(body?.rules) ? body.rules : [body];
  const results = rules.map((rule: any) => {
    try {
      const parsed = GuardRuleCreateSchema.parse(rule);
      validateEngineConfig(parsed.engine, parsed.engine_config);
      return { rule_id: parsed.rule_id, valid: true };
    } catch (err: any) {
      return {
        rule_id: rule?.rule_id || null,
        valid: false,
        error: err?.message || String(err),
        issues: err?.issues || undefined,
      };
    }
  });
  const allValid = results.every((r: { valid: boolean }) => r.valid);
  reply.code(allValid ? 200 : 422).send({ valid: allValid, results });
});

/**
 * 批量 upsert。YAML sync CLI 的主入口。
 * 支持 dry_run 预览、force 覆盖冲突、prune 删除 DB 中不在载荷内的规则。
 */
fastify.post('/api/v1/platform/guard-rules/bulk', async (request, reply) => {
  const body = request.body as any;
  const dryRun = Boolean(body?.dry_run);
  const force = Boolean(body?.force);
  const prune = Boolean(body?.prune);
  const rules: unknown[] = Array.isArray(body?.rules) ? body.rules : [];
  const source = getRequestSource(request);
  const actor = getRequestActor(request);

  // Step 1: 全部校验
  const parsed: Array<ReturnType<typeof GuardRuleCreateSchema.parse>> = [];
  const errors: Array<{ index: number; rule_id: string | null; error: string; issues?: unknown }> = [];
  for (let i = 0; i < rules.length; i++) {
    try {
      const rule = GuardRuleCreateSchema.parse(rules[i]);
      validateEngineConfig(rule.engine, rule.engine_config);
      parsed.push(rule);
    } catch (err: any) {
      errors.push({
        index: i,
        rule_id: (rules[i] as any)?.rule_id || null,
        error: err?.message || String(err),
        issues: err?.issues || undefined,
      });
    }
  }
  if (errors.length > 0) {
    return reply.code(422).send({ ok: false, error: 'validation failed', errors });
  }

  // Step 2: 和 DB 现状对比，计算差异
  const existingResult = await pool.query<GuardRuleRow>(
    `SELECT id, rule_id, name, description, category, tags, severity, applies_to,
            engine, engine_config, decision_mode, confidence_threshold, execution_mode,
            reason, "references", false_positive, test_positive, test_negative,
            status, version, enabled, last_modified_source
     FROM guard_rules`
  );
  const existingById = new Map(existingResult.rows.map(r => [r.rule_id, r]));
  const incomingIds = new Set(parsed.map(r => r.rule_id));

  const toCreate: typeof parsed = [];
  const toUpdate: typeof parsed = [];
  const conflicts: Array<{ rule_id: string; last_modified_source: string }> = [];
  const noChange: string[] = [];

  for (const rule of parsed) {
    const existing = existingById.get(rule.rule_id);
    if (!existing) {
      toCreate.push(rule);
      continue;
    }
    // 冲突检测：DB 里是 ui/api 改过的，现在要用 yaml 来源覆盖
    if (source === 'yaml' && existing.last_modified_source !== 'yaml' && !force) {
      conflicts.push({ rule_id: rule.rule_id, last_modified_source: existing.last_modified_source });
      continue;
    }
    // 内容是否实际有变化（对比关键字段）
    const changed = (
      existing.name !== rule.name ||
      (existing.description ?? null) !== (rule.description ?? null) ||
      existing.category !== rule.category ||
      JSON.stringify(existing.tags || []) !== JSON.stringify(rule.tags || []) ||
      existing.severity !== rule.severity ||
      JSON.stringify(existing.applies_to || []) !== JSON.stringify(rule.applies_to || []) ||
      existing.engine !== rule.engine ||
      JSON.stringify(existing.engine_config || {}) !== JSON.stringify(rule.engine_config || {}) ||
      existing.reason !== rule.reason ||
      existing.status !== rule.status ||
      existing.enabled !== rule.enabled
    );
    if (changed) {
      toUpdate.push(rule);
    } else {
      noChange.push(rule.rule_id);
    }
  }

  const toPrune: string[] = [];
  if (prune) {
    // yaml sync 来源的规则，如果本次载荷里没有，视为删除
    for (const existing of existingResult.rows) {
      if (!incomingIds.has(existing.rule_id) && existing.last_modified_source === 'yaml') {
        toPrune.push(existing.rule_id);
      }
    }
  }

  const summary = {
    to_create: toCreate.length,
    to_update: toUpdate.length,
    no_change: noChange.length,
    conflicts: conflicts.length,
    to_prune: toPrune.length,
  };

  if (dryRun) {
    return reply.send({
      ok: true,
      dry_run: true,
      summary,
      details: {
        create: toCreate.map(r => r.rule_id),
        update: toUpdate.map(r => r.rule_id),
        no_change: noChange,
        conflicts,
        prune: toPrune,
      },
    });
  }

  if (conflicts.length > 0 && !force) {
    return reply.code(409).send({
      ok: false,
      error: 'conflict with rules modified via ui/api; pass force=true to override',
      conflicts,
      summary,
    });
  }

  // Step 3: 事务内执行
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const rule of toCreate) {
      await client.query(
        `INSERT INTO guard_rules
           (rule_id, name, description, category, tags, severity, applies_to,
            engine, engine_config, decision_mode, confidence_threshold, execution_mode,
            reason, "references", false_positive, test_positive, test_negative,
            status, enabled, last_modified_source, last_modified_by, version)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,1)`,
        [
          rule.rule_id, rule.name, rule.description ?? null, rule.category, rule.tags ?? [],
          rule.severity, rule.applies_to, rule.engine, JSON.stringify(rule.engine_config ?? {}),
          rule.decision_mode, rule.confidence_threshold ?? null, rule.execution_mode,
          rule.reason, rule.references ?? [], rule.false_positive ?? null,
          rule.test_positive ?? [], rule.test_negative ?? [], rule.status, rule.enabled,
          source, actor || null,
        ]
      );
    }
    for (const rule of toUpdate) {
      await client.query(
        `UPDATE guard_rules SET
           name = $2, description = $3, category = $4, tags = $5, severity = $6, applies_to = $7,
           engine = $8, engine_config = $9, decision_mode = $10, confidence_threshold = $11, execution_mode = $12,
           reason = $13, "references" = $14, false_positive = $15, test_positive = $16, test_negative = $17,
           status = $18, enabled = $19, last_modified_source = $20, last_modified_by = $21,
           version = version + 1, updated_at = NOW()
         WHERE rule_id = $1`,
        [
          rule.rule_id, rule.name, rule.description ?? null, rule.category, rule.tags ?? [],
          rule.severity, rule.applies_to, rule.engine, JSON.stringify(rule.engine_config ?? {}),
          rule.decision_mode, rule.confidence_threshold ?? null, rule.execution_mode,
          rule.reason, rule.references ?? [], rule.false_positive ?? null,
          rule.test_positive ?? [], rule.test_negative ?? [], rule.status, rule.enabled,
          source, actor || null,
        ]
      );
    }
    if (toPrune.length > 0) {
      await client.query(`DELETE FROM guard_rules WHERE rule_id = ANY($1::text[])`, [toPrune]);
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }

  const policy_version = summary.to_create + summary.to_update + summary.to_prune > 0
    ? await bumpPolicyVersion()
    : (await pool.query<{ policy_version: string }>(
        `SELECT policy_version FROM guard_policy WHERE id = 1`
      )).rows[0]?.policy_version || '';

  reply.send({ ok: true, dry_run: false, summary, policy_version });
});

/**
 * 导出：把 DB 中所有规则以 "可直接写成 YAML" 的 JSON 结构返回。
 * rules-sync CLI 负责转成 YAML 文件写磁盘。
 */
fastify.get('/api/v1/platform/guard-rules/export', async (request, reply) => {
  const { status, last_modified_source } = request.query as any;
  const params: any[] = [];
  let query = `SELECT rule_id, name, description, category, tags, severity, applies_to,
                      engine, engine_config, decision_mode, confidence_threshold, execution_mode,
                      reason, "references", false_positive, test_positive, test_negative,
                      status, enabled, last_modified_source
               FROM guard_rules WHERE 1=1`;
  if (status) {
    params.push(status);
    query += ` AND status = $${params.length}`;
  }
  if (last_modified_source) {
    params.push(last_modified_source);
    query += ` AND last_modified_source = $${params.length}`;
  }
  query += ` ORDER BY category ASC, rule_id ASC`;
  const result = await pool.query(query, params);

  // 按 category 分组，方便 CLI 按类别拆成多个 YAML 文件
  const byCategory: Record<string, any[]> = {};
  for (const row of result.rows) {
    const cat = row.category || 'other';
    if (!byCategory[cat]) byCategory[cat] = [];
    // 清理：去掉 null/undefined/空数组字段，让 YAML 更干净
    const clean: any = { rule_id: row.rule_id, name: row.name, severity: row.severity, category: row.category };
    if (row.description) clean.description = row.description;
    if (Array.isArray(row.tags) && row.tags.length) clean.tags = row.tags;
    clean.applies_to = row.applies_to;
    clean.engine = row.engine;
    clean.engine_config = row.engine_config || {};
    if (row.decision_mode && row.decision_mode !== 'deterministic') clean.decision_mode = row.decision_mode;
    if (row.confidence_threshold !== null && row.confidence_threshold !== undefined) clean.confidence_threshold = Number(row.confidence_threshold);
    if (row.execution_mode && row.execution_mode !== 'sync') clean.execution_mode = row.execution_mode;
    clean.reason = row.reason;
    if (Array.isArray(row.references) && row.references.length) clean.references = row.references;
    if (row.false_positive) clean.false_positive = row.false_positive;
    if (Array.isArray(row.test_positive) && row.test_positive.length) clean.test_positive = row.test_positive;
    if (Array.isArray(row.test_negative) && row.test_negative.length) clean.test_negative = row.test_negative;
    if (row.status !== 'published') clean.status = row.status;
    if (row.enabled === false) clean.enabled = false;
    byCategory[cat].push(clean);
  }

  reply.send({
    total: result.rows.length,
    categories: Object.keys(byCategory).sort(),
    rules_by_category: byCategory,
  });
});

// 规则测试：输入一段内容 + op，返回该 op 下命中的启用规则
fastify.post('/api/v1/platform/guard-rules/test', async (request, reply) => {
  const schema = z.object({
    op: OpPointSchema,
    input: z.string().min(1).max(20000),
  });
  const parsed = schema.safeParse(request.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'op and input are required', details: parsed.error.issues });
  }
  const { op, input } = parsed.data;

  const result = await pool.query<GuardRuleRow>(
    `SELECT id, rule_id, name, category, severity, applies_to, engine, engine_config, reason
     FROM guard_rules
     WHERE enabled = TRUE AND status = 'published' AND $1 = ANY(applies_to)
     ORDER BY id ASC`,
    [op]
  );

  const matches: any[] = [];
  for (const rule of result.rows) {
    try {
      if (rule.engine === 'regex') {
        const cfg = rule.engine_config || {};
        const pattern = typeof cfg.pattern === 'string' ? cfg.pattern : '';
        const flags = typeof cfg.flags === 'string' ? cfg.flags : (op === 'exec' ? 'i' : 'im');
        if (!pattern) continue;
        if (new RegExp(pattern, flags).test(input)) matches.push(rule);
      } else if (rule.engine === 'keyword') {
        const cfg = rule.engine_config || {};
        const keywords = Array.isArray(cfg.keywords) ? cfg.keywords as string[] : [];
        const caseSensitive = Boolean(cfg.case_sensitive);
        const haystack = caseSensitive ? input : input.toLowerCase();
        const hit = keywords.some(kw => haystack.includes(caseSensitive ? kw : kw.toLowerCase()));
        if (hit) matches.push(rule);
      }
      // llm/hybrid 引擎需要后端有 LLM Gateway 能力，此处暂不本地测试
    } catch {
      // 规则本身编译错误，跳过
    }
  }

  reply.send({ matched: matches.length > 0, matches });
});

// LLM 检测接口（预留，当前返回 501）
fastify.post('/api/v1/platform/llm-detect', async (_request, reply) => {
  reply.code(501).send({
    error: 'Not Implemented',
    message: 'LLM detection engine is reserved for future use. Contact platform admin to enable.',
  });
});

// ───────────────────────────────────────────────────
// Agent Release 管理（支持平台推送 Agent 升级）
// ───────────────────────────────────────────────────

/**
 * 列出所有 Agent 发布版本
 */
fastify.get('/api/v1/platform/agent-releases', async (_request, reply) => {
  const result = await pool.query(
    `SELECT id, version, tgz_filename, tgz_size, sha256, release_notes,
            is_latest, uploaded_by, created_at
     FROM agent_releases
     ORDER BY created_at DESC`
  );
  reply.send(result.rows);
});

/**
 * 上传新版本 Agent tgz
 * multipart form:
 *   file:         tgz 文件（必填）
 *   version:      版本号（必填，如 1.1.0）
 *   release_notes:  版本说明（可选）
 *   set_latest:   是否设为默认升级目标（true/false）
 */
fastify.post('/api/v1/platform/agent-releases', async (request, reply) => {
  const parts = request.parts();
  let version = '';
  let releaseNotes = '';
  let setLatest = false;
  let tempFilePath: string | null = null;
  let uploadedFilename: string | null = null;

  try {
    for await (const part of parts) {
      if (part.type === 'file') {
        if (!part.filename.endsWith('.tgz') && !part.filename.endsWith('.tar.gz')) {
          return reply.code(400).send({ error: 'file must be .tgz or .tar.gz' });
        }
        // 临时写入，等 version 解析出来再重命名
        tempFilePath = path.join(AGENT_RELEASES_DIR, `.upload-${randomBytes(8).toString('hex')}.tmp`);
        uploadedFilename = part.filename;
        await pipeline(part.file, (await import('fs')).createWriteStream(tempFilePath));
      } else {
        if (part.fieldname === 'version') version = String(part.value).trim();
        if (part.fieldname === 'release_notes') releaseNotes = String(part.value);
        if (part.fieldname === 'set_latest') setLatest = String(part.value) === 'true';
      }
    }

    if (!tempFilePath) return reply.code(400).send({ error: 'file is required' });
    if (!version || !/^\d+\.\d+\.\d+(-[\w.-]+)?$/.test(version)) {
      if (tempFilePath && existsSync(tempFilePath)) unlinkSync(tempFilePath);
      return reply.code(400).send({ error: 'version must be a valid semver (e.g. 1.1.0 or 1.1.0-beta)' });
    }

    // 计算 SHA256
    const hash = createHash('sha256');
    const readStream = createReadStream(tempFilePath);
    for await (const chunk of readStream) hash.update(chunk as Buffer);
    const sha256 = hash.digest('hex');
    const size = statSync(tempFilePath).size;

    // 重命名为规范名
    const finalFilename = `guard-client-${version}.tgz`;
    const finalPath = path.join(AGENT_RELEASES_DIR, finalFilename);
    if (existsSync(finalPath)) unlinkSync(finalPath);
    (await import('fs')).renameSync(tempFilePath, finalPath);
    tempFilePath = null;

    // 写 DB
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      if (setLatest) {
        await client.query(`UPDATE agent_releases SET is_latest = FALSE WHERE is_latest = TRUE`);
      }
      const result = await client.query(
        `INSERT INTO agent_releases (version, tgz_filename, tgz_size, sha256, release_notes, is_latest, uploaded_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (version) DO UPDATE SET
           tgz_filename = EXCLUDED.tgz_filename,
           tgz_size = EXCLUDED.tgz_size,
           sha256 = EXCLUDED.sha256,
           release_notes = EXCLUDED.release_notes,
           is_latest = EXCLUDED.is_latest
         RETURNING *`,
        [version, finalFilename, size, sha256, releaseNotes || null, setLatest, 'platform']
      );
      await client.query('COMMIT');
      reply.code(201).send({ release: result.rows[0] });
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  } catch (err: any) {
    if (tempFilePath && existsSync(tempFilePath)) {
      try { unlinkSync(tempFilePath); } catch {}
    }
    throw err;
  }
});

/**
 * 设置某个版本为 latest / 取消 latest
 */
fastify.put('/api/v1/platform/agent-releases/:version/latest', async (request, reply) => {
  const { version } = request.params as { version: string };
  const { is_latest } = request.body as { is_latest: boolean };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (is_latest) {
      await client.query(`UPDATE agent_releases SET is_latest = FALSE WHERE is_latest = TRUE`);
      await client.query(`UPDATE agent_releases SET is_latest = TRUE WHERE version = $1`, [version]);
    } else {
      await client.query(`UPDATE agent_releases SET is_latest = FALSE WHERE version = $1`, [version]);
    }
    await client.query('COMMIT');
    reply.send({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
});

/**
 * 删除版本（tgz 文件也一起删）
 */
fastify.delete('/api/v1/platform/agent-releases/:version', async (request, reply) => {
  const { version } = request.params as { version: string };
  const result = await pool.query(
    `DELETE FROM agent_releases WHERE version = $1 RETURNING tgz_filename`,
    [version]
  );
  if (result.rows.length === 0) return reply.code(404).send({ error: 'release not found' });

  const filename = result.rows[0].tgz_filename;
  const filePath = path.join(AGENT_RELEASES_DIR, filename);
  try {
    if (existsSync(filePath)) unlinkSync(filePath);
  } catch (err: any) {
    fastify.log.warn(`删除 tgz 文件失败: ${filePath} - ${err.message}`);
  }
  reply.send({ ok: true, deleted: filename });
});

/**
 * 指定机器的目标版本（单机定点升级）
 * body: { target_version: '1.1.0' | null }  传 null 表示清除
 */
fastify.put('/api/v1/platform/machines/:pod_id/target-version', async (request, reply) => {
  const { pod_id } = request.params as { pod_id: string };
  const { target_version } = request.body as { target_version: string | null };

  if (target_version) {
    const check = await pool.query(`SELECT 1 FROM agent_releases WHERE version = $1`, [target_version]);
    if (check.rows.length === 0) return reply.code(404).send({ error: 'version not found' });
  }

  const result = await pool.query(
    `UPDATE pods SET guard_target_version = $2::VARCHAR, guard_upgrade_status = CASE WHEN $2::VARCHAR IS NULL THEN NULL ELSE 'pending' END, guard_upgrade_error = NULL WHERE pod_id = $1 RETURNING pod_id, guard_target_version`,
    [pod_id, target_version]
  );
  if (result.rows.length === 0) return reply.code(404).send({ error: 'pod not found' });
  reply.send({ ok: true, pod_id, target_version });
});

/**
 * 把指定版本推送给一批机器（灵活目标）
 * body:
 *   target_pods:  string[]   白名单：只推给这些 agent_id/pod_id（与 only_online/exclude_pods 二选一）
 *   only_online:  boolean    仅推给在线机器（最近 5 分钟有 heartbeat），默认 true；仅 target_pods 为空时生效
 *   exclude_pods: string[]   排除名单，仅 target_pods 为空时生效
 */
fastify.post('/api/v1/platform/agent-releases/:version/rollout', async (request, reply) => {
  const { version } = request.params as { version: string };
  const { target_pods = [], only_online = true, exclude_pods = [] } = (request.body || {}) as {
    target_pods?: string[];
    only_online?: boolean;
    exclude_pods?: string[];
  };

  const check = await pool.query(`SELECT 1 FROM agent_releases WHERE version = $1`, [version]);
  if (check.rows.length === 0) return reply.code(404).send({ error: 'version not found' });

  const params: any[] = [version];
  let where = '';

  if (target_pods.length > 0) {
    // 白名单模式：pod_id 或 agent_id 匹配任一
    params.push(target_pods);
    where = `WHERE pod_id = ANY($${params.length}::text[]) OR agent_id = ANY($${params.length}::text[])`;
  } else {
    // 条件模式
    const conditions: string[] = [];
    if (only_online) conditions.push(`last_heartbeat >= NOW() - INTERVAL '5 minutes'`);
    if (exclude_pods.length > 0) {
      params.push(exclude_pods);
      conditions.push(`pod_id != ALL($${params.length}::text[]) AND (agent_id IS NULL OR agent_id != ALL($${params.length}::text[]))`);
    }
    where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  }

  const result = await pool.query(
    `UPDATE pods SET
       guard_target_version = $1,
       guard_upgrade_status = 'pending',
       guard_upgrade_error = NULL
     ${where}
     RETURNING pod_id, display_name`,
    params
  );
  reply.send({
    ok: true,
    target_version: version,
    affected: result.rowCount,
    pods: result.rows,
  });
});

/**
 * Agent 上报升级状态（静默 prepare 模式）
 *
 * 状态流转：
 *   pending -> downloading -> verifying -> installing -> ready
 *                                                         ↓
 *                                                  等 gateway restart
 *                                                         ↓
 *                                              (新版 Agent 第一次 heartbeat 时自动识别为 success)
 */
fastify.post('/api/v1/terminal/upgrade-status', async (request, reply) => {
  const body = request.body as any;
  const authClient = (request as any).clientAuth;
  const agentId = authClient?.client_id || body?.agent_id;
  if (!agentId) return reply.code(400).send({ error: 'agent_id required' });

  const status = String(body?.status || '').toLowerCase();
  if (!['pending', 'downloading', 'verifying', 'installing', 'ready', 'success', 'failed', 'skipped'].includes(status)) {
    return reply.code(400).send({ error: 'invalid status' });
  }
  const error = body?.error ? String(body.error).slice(0, 2000) : null;

  // skipped 和 success：清掉 target_version（升级流程结束）
  // ready 和中间态：保留 target_version，等新 gateway 起来后触发真实的 success
  const clearTarget = status === 'success' || status === 'skipped';

  await pool.query(
    `UPDATE pods SET
       guard_upgrade_status = $2,
       guard_upgrade_error = $3,
       guard_upgrade_at = NOW()
       ${clearTarget ? ', guard_target_version = NULL' : ''}
     WHERE pod_id = $1 OR agent_id = $1`,
    [agentId, status, error]
  );
  reply.send({ ok: true });
});

// 全局威胁态势
fastify.get('/api/v1/platform/threat-overview', async (request, reply) => {
  const { hours = '0' } = request.query as any;
  const hoursNum = Math.min(Math.max(parseInt(hours, 10) || 0, 0), 24 * 30);

  let timeFilter = '';
  const params: any[] = [];
  if (hoursNum > 0) {
    params.push(`${hoursNum} hours`);
    timeFilter = `WHERE event_time >= NOW() - $1::interval`;
  }

  const result = await pool.query(`
    SELECT cluster_name, namespace,
      COUNT(DISTINCT pod_id) AS pod_count,
      COUNT(*) AS total_events,
      COUNT(*) FILTER (WHERE severity = 'critical') AS critical_count,
      COUNT(*) FILTER (WHERE severity = 'high') AS high_count,
      COUNT(*) FILTER (WHERE severity = 'medium') AS medium_count,
      MAX(event_time) AS last_event_time
    FROM command_events ${timeFilter}
    GROUP BY cluster_name, namespace
    ORDER BY critical_count DESC
  `, params);
  reply.send(result.rows);
});

// Pod 列表
fastify.get('/api/v1/platform/machines', async (request, reply) => {
  const result = await pool.query('SELECT * FROM v_pod_health ORDER BY critical_count_24h DESC');
  reply.send(result.rows);
});

// 安全事件列表（支持按 Pod 过滤）
fastify.get('/api/v1/platform/security-events', async (request, reply) => {
  const { pod_id, cluster_name, namespace, limit = 500 } = request.query as any;
  const limitNum = parseLimit(limit, 500);

  let query = 'SELECT * FROM security_events WHERE 1=1';
  const params: any[] = [];

  if (pod_id) {
    params.push(pod_id);
    query += ` AND pod_id = $${params.length}`;
  }
  if (cluster_name) {
    params.push(cluster_name);
    query += ` AND cluster_name = $${params.length}`;
  }
  if (namespace) {
    params.push(namespace);
    query += ` AND namespace = $${params.length}`;
  }

  params.push(limitNum);
  query += ` ORDER BY event_time DESC LIMIT $${params.length}`;

  const result = await pool.query(query, params);
  reply.send(result.rows);
});

// 危险命令事件查询
fastify.get('/api/v1/platform/command-events', async (request, reply) => {
  const { pod_id, severity, action, limit = 200 } = request.query as any;
  const limitNum = parseLimit(limit, 200);

  let query = 'SELECT * FROM command_events WHERE 1=1';
  const params: any[] = [];

  if (pod_id) {
    params.push(pod_id);
    query += ` AND pod_id = $${params.length}`;
  }
  if (severity) {
    params.push(severity);
    query += ` AND severity = $${params.length}`;
  }
  if (action) {
    params.push(action);
    query += ` AND action = $${params.length}`;
  }

  params.push(limitNum);
  query += ` ORDER BY event_time DESC LIMIT $${params.length}`;

  const result = await pool.query(query, params);
  reply.send(result.rows);
});

// 运行时安全审计日志（合并所有监测类型）
fastify.get('/api/v1/platform/runtime-audit-logs', async (request, reply) => {
  const { pod_id, severity, action, limit = 500 } = request.query as any;

  // 从 command_events 取
  let cmdQuery = `SELECT id, event_id, pod_id, cluster_name, namespace, command, tool_name, rule_id, severity, reason, category, action, event_time, session_key, 'command' as source FROM command_events WHERE 1=1`;
  const cmdParams: any[] = [];
  if (pod_id) { cmdParams.push(pod_id); cmdQuery += ` AND pod_id = $${cmdParams.length}`; }
  if (severity) { cmdParams.push(severity); cmdQuery += ` AND severity = $${cmdParams.length}`; }
  if (action) { cmdParams.push(action); cmdQuery += ` AND action = $${cmdParams.length}`; }

  // 从 security_events 取，映射成统一格式
  let secQuery = `SELECT id, event_id, pod_id, cluster_name, namespace, event_info as command, '' as tool_name, sub_category as rule_id, threat_level as severity, recommendation as reason, category, 'allow' as action, event_time, '' as session_key, 'security' as source FROM security_events WHERE 1=1`;
  const secParams: any[] = [];
  if (pod_id) { secParams.push(pod_id); secQuery += ` AND pod_id = $${secParams.length}`; }
  if (severity) { secParams.push(severity); secQuery += ` AND threat_level = $${secParams.length}`; }

  const limitNum = parseLimit(limit, 500);
  const unionQuery = `(${cmdQuery}) UNION ALL (${secQuery}) ORDER BY event_time DESC LIMIT ${limitNum}`;

  const result = await pool.query(unionQuery, [...cmdParams, ...secParams]);
  reply.send(result.rows);
});
const start = async () => {
  try {
    const port = parseInt(process.env.PORT || '3000');
    await fastify.listen({ port, host: '0.0.0.0' });
    console.log(`🚀 Platform Server 启动成功: http://0.0.0.0:${port}`);
  } catch (err) {
    fastify.log.error(err);
    process.exit(1);
  }
};

start();
