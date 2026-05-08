/**
 * Regex 检测引擎
 *
 * engine_config 格式：
 *   { pattern: string, flags?: string }
 */

import { registerEngine, type DetectorEngine, type CompiledRule, type Rule } from '../detector-engine.js';

export const regexEngine: DetectorEngine = {
  name: 'regex',

  compile(rule: Rule): CompiledRule | null {
    const pattern = typeof rule.engine_config?.pattern === 'string' ? rule.engine_config.pattern : '';
    if (!pattern) {
      console.warn(`[Guard] regex rule ${rule.id} missing engine_config.pattern`);
      return null;
    }
    const flags = typeof rule.engine_config?.flags === 'string' ? rule.engine_config.flags : 'i';
    let regex: RegExp;
    try {
      regex = new RegExp(pattern, flags);
    } catch (err: any) {
      console.warn(`[Guard] invalid regex in rule ${rule.id}: ${err.message}`);
      return null;
    }

    return {
      rule_id: rule.id,
      severity: rule.severity,
      category: rule.category,
      reason: rule.reason,
      applies_to: rule.applies_to,
      engine: 'regex',
      async run(ctx) {
        if (regex.test(ctx.content)) {
          return {
            matched: true,
            rule_id: rule.id,
            name: rule.name,
            severity: rule.severity,
            category: rule.category,
            reason: rule.reason,
            op_point: ctx.op,
            decision_engine: 'regex',
          };
        }
        return { matched: false };
      },
    };
  },
};

registerEngine(regexEngine);
