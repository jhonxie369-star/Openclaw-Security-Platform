#!/usr/bin/env node
/**
 * Rules Sync CLI
 *
 * 三个子命令：
 *   sync   <dir>  读取 YAML 文件，调 Platform API 批量 upsert
 *   export <dir>  从 Platform API 导出所有规则，写到 YAML 文件（按 category 分文件）
 *   diff   <dir>  预览 sync 会产生哪些差异（不执行）
 *
 * 环境变量：
 *   PLATFORM_URL              默认 http://localhost:3300
 *   PLATFORM_ADMIN_USERNAME   Basic Auth 用户名
 *   PLATFORM_ADMIN_PASSWORD   Basic Auth 密码
 *   PLATFORM_AUTH_TOKEN       或者用 Bearer Token
 *   RULES_ACTOR               记录修改人，默认 'rules-sync-cli'
 */

import { readdirSync, readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import path from 'path';
import { pathToFileURL } from 'url';
import yaml from 'js-yaml';

interface SyncRule {
  rule_id: string;
  name: string;
  description?: string | null;
  category: string;
  tags?: string[];
  severity: 'critical' | 'high' | 'medium' | 'low';
  applies_to: Array<'exec' | 'write' | 'edit'>;
  engine: string;
  engine_config: Record<string, unknown>;
  decision_mode?: 'deterministic' | 'probabilistic';
  confidence_threshold?: number | null;
  execution_mode?: 'sync' | 'async';
  reason: string;
  references?: string[];
  false_positive?: string | null;
  test_positive?: string[];
  test_negative?: string[];
  status?: 'draft' | 'testing' | 'published' | 'deprecated';
  enabled?: boolean;
}

interface BulkResponse {
  ok: boolean;
  dry_run?: boolean;
  summary?: {
    to_create: number;
    to_update: number;
    no_change: number;
    conflicts: number;
    to_prune: number;
  };
  details?: {
    create: string[];
    update: string[];
    no_change: string[];
    conflicts: Array<{ rule_id: string; last_modified_source: string }>;
    prune: string[];
  };
  conflicts?: Array<{ rule_id: string; last_modified_source: string }>;
  error?: string;
  errors?: Array<{ index: number; rule_id: string | null; error: string }>;
  policy_version?: string;
}

interface ExportResponse {
  total: number;
  categories: string[];
  rules_by_category: Record<string, SyncRule[]>;
}

function getPlatformUrl(): string {
  return process.env.PLATFORM_URL || 'http://localhost:3300';
}

function getAuthHeader(): Record<string, string> {
  const token = process.env.PLATFORM_AUTH_TOKEN || process.env.ADMIN_TOKEN;
  if (token) return { Authorization: `Bearer ${token}` };
  const user = process.env.PLATFORM_ADMIN_USERNAME || process.env.ADMIN_USERNAME || 'admin';
  const pass = process.env.PLATFORM_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD || '';
  if (!pass) {
    throw new Error('缺少认证凭证：请设置 PLATFORM_AUTH_TOKEN 或 PLATFORM_ADMIN_PASSWORD');
  }
  const encoded = Buffer.from(`${user}:${pass}`).toString('base64');
  return { Authorization: `Basic ${encoded}` };
}

async function callApi<T>(method: string, path: string, body?: unknown): Promise<T> {
  const url = `${getPlatformUrl()}${path}`;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Source': 'yaml',
    'X-Actor': process.env.RULES_ACTOR || 'rules-sync-cli',
    ...getAuthHeader(),
  };
  const res = await fetch(url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data: any;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text };
  }
  if (!res.ok && res.status !== 422 && res.status !== 409) {
    throw new Error(`API ${method} ${path} → ${res.status}: ${text.slice(0, 500)}`);
  }
  return { ...data, __status: res.status } as T;
}

function loadYamlFiles(dir: string): SyncRule[] {
  if (!existsSync(dir)) {
    throw new Error(`规则目录不存在: ${dir}`);
  }
  const files = readdirSync(dir).filter(f => f.endsWith('.yaml') || f.endsWith('.yml'));
  const allRules: SyncRule[] = [];
  for (const file of files) {
    const fullPath = path.join(dir, file);
    const content = readFileSync(fullPath, 'utf-8');
    const parsed = yaml.load(content) as any;
    if (!parsed) continue;
    const rules: unknown[] = Array.isArray(parsed) ? parsed : Array.isArray(parsed.rules) ? parsed.rules : [];
    for (const rule of rules) {
      allRules.push(rule as SyncRule);
    }
    console.log(`[rules-sync] 加载 ${file}: ${rules.length} 条规则`);
  }
  // 重复 rule_id 检测
  const seen = new Map<string, string>();
  for (const rule of allRules) {
    const prev = seen.get(rule.rule_id);
    if (prev) {
      throw new Error(`重复的 rule_id: ${rule.rule_id}`);
    }
    seen.set(rule.rule_id, rule.rule_id);
  }
  return allRules;
}

function printSummary(resp: BulkResponse): void {
  const s = resp.summary;
  if (!s) return;
  console.log('');
  console.log('────────── 同步摘要 ──────────');
  console.log(`  新建:    ${s.to_create}`);
  console.log(`  更新:    ${s.to_update}`);
  console.log(`  无变化:  ${s.no_change}`);
  console.log(`  冲突:    ${s.conflicts}`);
  console.log(`  删除:    ${s.to_prune}`);
  console.log('──────────────────────────────');
  if (resp.policy_version) {
    console.log(`  新 policy_version: ${resp.policy_version}`);
  }
  if (resp.details?.conflicts?.length) {
    console.log('');
    console.log('⚠️  冲突规则（这些规则在 DB 中被 UI/API 修改过，YAML 默认不覆盖）:');
    for (const c of resp.details.conflicts) {
      console.log(`    - ${c.rule_id} (last_modified_source=${c.last_modified_source})`);
    }
    console.log('    使用 --force 强制覆盖');
  }
}

async function cmdDiff(dir: string): Promise<void> {
  const rules = loadYamlFiles(dir);
  console.log(`[rules-sync] 共 ${rules.length} 条规则（dry-run）`);
  const resp = await callApi<BulkResponse>('POST', '/api/v1/platform/guard-rules/bulk', {
    rules,
    dry_run: true,
    prune: true,
  });
  if ((resp as any).__status === 422 && resp.errors) {
    console.error('❌ 规则校验失败:');
    for (const e of resp.errors) {
      console.error(`  [${e.index}] ${e.rule_id || '(unknown)'}: ${e.error}`);
    }
    process.exit(1);
  }
  printSummary(resp);
  if (resp.details) {
    if (resp.details.create.length) {
      console.log('');
      console.log('📝 将新建:');
      for (const id of resp.details.create) console.log(`    + ${id}`);
    }
    if (resp.details.update.length) {
      console.log('');
      console.log('✏️  将更新:');
      for (const id of resp.details.update) console.log(`    * ${id}`);
    }
    if (resp.details.prune.length) {
      console.log('');
      console.log('🗑️  将删除（YAML 里没有、DB 里 yaml 来源）:');
      for (const id of resp.details.prune) console.log(`    - ${id}`);
    }
  }
}

async function cmdSync(dir: string, opts: { force: boolean; prune: boolean }): Promise<void> {
  const rules = loadYamlFiles(dir);
  console.log(`[rules-sync] 共 ${rules.length} 条规则，开始同步到 ${getPlatformUrl()}`);
  const resp = await callApi<BulkResponse>('POST', '/api/v1/platform/guard-rules/bulk', {
    rules,
    force: opts.force,
    prune: opts.prune,
  });
  if ((resp as any).__status === 422 && resp.errors) {
    console.error('❌ 规则校验失败:');
    for (const e of resp.errors) {
      console.error(`  [${e.index}] ${e.rule_id || '(unknown)'}: ${e.error}`);
    }
    process.exit(1);
  }
  if ((resp as any).__status === 409) {
    console.error('❌ 同步失败：存在冲突');
    printSummary(resp);
    process.exit(2);
  }
  printSummary(resp);
  console.log('');
  console.log('✅ 同步完成');
}

async function cmdExport(dir: string): Promise<void> {
  const resp = await callApi<ExportResponse>('GET', '/api/v1/platform/guard-rules/export');
  console.log(`[rules-sync] 从平台导出 ${resp.total} 条规则，按 category 拆分到 ${resp.categories.length} 个文件`);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  for (const [category, rules] of Object.entries(resp.rules_by_category)) {
    const file = path.join(dir, `${category}.yaml`);
    const yamlText = yaml.dump({ rules }, {
      lineWidth: 140,
      quotingType: "'",
      forceQuotes: false,
      noRefs: true,
      sortKeys: false,
    });
    writeFileSync(file, `# ${category} 规则（自动导出，编辑后请执行 npm run rules:sync）\n${yamlText}`);
    console.log(`  写入 ${file} (${rules.length} 条)`);
  }
  console.log('');
  console.log('✅ 导出完成');
}

async function main(): Promise<void> {
  const [, , sub, dirArg, ...flags] = process.argv;
  const dir = path.resolve(process.cwd(), dirArg || '../rules');
  const force = flags.includes('--force');
  const prune = !flags.includes('--no-prune');  // 默认 sync 带 prune，用 --no-prune 关闭

  switch (sub) {
    case 'sync':
      await cmdSync(dir, { force, prune });
      break;
    case 'diff':
      await cmdDiff(dir);
      break;
    case 'export':
      await cmdExport(dir);
      break;
    default:
      console.log('Usage:');
      console.log('  rules:sync sync   <dir>  [--force] [--no-prune]');
      console.log('  rules:sync diff   <dir>');
      console.log('  rules:sync export <dir>');
      process.exit(1);
  }
}

const isMain = import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  main().catch(err => {
    console.error('[rules-sync] 失败:', err.message || err);
    process.exit(1);
  });
}
