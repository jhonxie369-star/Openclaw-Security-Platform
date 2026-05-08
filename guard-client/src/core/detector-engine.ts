/**
 * Detector Engine 抽象层
 *
 * 为将来接入 LLM / hybrid / keyword 等检测引擎预留扩展点。
 * 当前版本只实现 regex 引擎。
 */

// OpenClaw hook 点：与 platform-server 对齐
export type OpPoint = 'exec' | 'write' | 'edit';

export interface Rule {
  id: string;
  name?: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  applies_to: OpPoint[];
  engine: 'regex' | 'keyword' | 'ast' | 'llm' | 'hybrid' | 'custom';
  engine_config: Record<string, any>;
  decision_mode?: 'deterministic' | 'probabilistic';
  confidence_threshold?: number | null;
  execution_mode?: 'sync' | 'async';
  reason: string;
}

export interface DetectContext {
  op: OpPoint;
  content: string;
  toolName?: string;
  meta?: Record<string, any>;
}

export interface DetectResult {
  matched: boolean;
  rule_id?: string;
  name?: string;
  severity?: string;
  category?: string;
  reason?: string;
  op_point?: OpPoint;
  decision_engine?: string;
  confidence?: number;
  llm_reasoning?: string;
}

export interface CompiledRule {
  rule_id: string;
  severity: string;
  category: string;
  reason: string;
  applies_to: OpPoint[];
  engine: string;
  /** 执行检测；Promise 返回，为 LLM 异步检测预留 */
  run(ctx: DetectContext): Promise<DetectResult>;
}

export interface DetectorEngine {
  name: string;
  /** 编译阶段（启动/规则更新时）把 Rule 转为可执行的 CompiledRule */
  compile(rule: Rule): CompiledRule | null;
}

const engines = new Map<string, DetectorEngine>();

export function registerEngine(engine: DetectorEngine): void {
  engines.set(engine.name, engine);
}

export function getEngine(name: string): DetectorEngine | null {
  return engines.get(name) || null;
}

export function listEngines(): string[] {
  return Array.from(engines.keys());
}

/** 按引擎类型编译一批规则，跳过不支持的或配置错误的规则 */
export function compileRules(rules: Rule[]): CompiledRule[] {
  const compiled: CompiledRule[] = [];
  for (const rule of rules) {
    const engine = getEngine(rule.engine);
    if (!engine) {
      console.warn(`[Guard] engine not registered: ${rule.engine} (rule ${rule.id})`);
      continue;
    }
    try {
      const result = engine.compile(rule);
      if (result) compiled.push(result);
    } catch (err: any) {
      console.warn(`[Guard] failed to compile rule ${rule.id}:`, err.message);
    }
  }
  return compiled;
}
