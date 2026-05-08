/**
 * 检测器主入口
 *
 * 规则全部由平台通过 heartbeat 下发，客户端不再携带任何本地规则。
 * 启动时规则池为空，首次 heartbeat 成功后才加载规则。
 *
 * 设计要点：
 * 1. 按 OpenClaw hook 点（op）筛选适用规则
 * 2. 调用对应引擎执行检测
 * 3. detect() 返回 Promise，为将来 LLM 异步引擎预留
 */

import { compileRules, type CompiledRule, type DetectContext, type DetectResult, type OpPoint, type Rule } from './detector-engine.js';

// 注册所有引擎（副作用导入）
import './engines/regex-engine.js';
import './engines/keyword-engine.js';

export type { Rule, DetectContext, DetectResult, OpPoint };

let compiledPool: CompiledRule[] = [];

/**
 * 重新加载规则池（由 heartbeat 回调触发）
 * @param rules 平台下发的规则（已是新 Rule 模型）
 */
export function loadRules(rules: Rule[] = []): void {
  compiledPool = compileRules(rules);

  const byOp: Record<OpPoint, number> = { exec: 0, write: 0, edit: 0 };
  for (const rule of compiledPool) {
    for (const op of rule.applies_to) {
      if (op in byOp) byOp[op]++;
    }
  }
  console.log(`[Guard] loaded ${compiledPool.length} rules (exec=${byOp.exec}, write=${byOp.write}, edit=${byOp.edit})`);
}

/**
 * 执行检测：按 op 筛选适用规则，串行执行，首条命中即返回
 */
export async function detect(ctx: DetectContext): Promise<DetectResult> {
  if (!ctx.content || compiledPool.length === 0) return { matched: false };

  const applicable = compiledPool.filter(r => r.applies_to.includes(ctx.op));
  for (const rule of applicable) {
    try {
      const result = await rule.run(ctx);
      if (result.matched) return result;
    } catch (err: any) {
      console.warn(`[Guard] rule ${rule.rule_id} run error: ${err.message}`);
    }
  }
  return { matched: false };
}

export function getRuleCount(): number {
  return compiledPool.length;
}

export function getRuleCountByOp(): Record<OpPoint, number> {
  const counts: Record<OpPoint, number> = { exec: 0, write: 0, edit: 0 };
  for (const rule of compiledPool) {
    for (const op of rule.applies_to) {
      if (op in counts) counts[op]++;
    }
  }
  return counts;
}
