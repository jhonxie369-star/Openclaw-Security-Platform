/**
 * Keyword 检测引擎
 *
 * engine_config 格式：
 *   { keywords: string[], case_sensitive?: boolean }
 */

import { registerEngine, type DetectorEngine, type CompiledRule, type Rule } from '../detector-engine.js';

export const keywordEngine: DetectorEngine = {
  name: 'keyword',

  compile(rule: Rule): CompiledRule | null {
    const cfg = rule.engine_config || {};
    const keywords = Array.isArray(cfg.keywords) ? cfg.keywords.filter((k: any) => typeof k === 'string' && k) : [];
    if (keywords.length === 0) {
      console.warn(`[Guard] keyword rule ${rule.id} missing engine_config.keywords`);
      return null;
    }
    const caseSensitive = Boolean(cfg.case_sensitive);
    const normalizedKeywords = caseSensitive ? keywords : keywords.map((k: string) => k.toLowerCase());

    return {
      rule_id: rule.id,
      severity: rule.severity,
      category: rule.category,
      reason: rule.reason,
      applies_to: rule.applies_to,
      engine: 'keyword',
      async run(ctx) {
        const haystack = caseSensitive ? ctx.content : ctx.content.toLowerCase();
        const hit = normalizedKeywords.some(k => haystack.includes(k));
        if (hit) {
          return {
            matched: true,
            rule_id: rule.id,
            name: rule.name,
            severity: rule.severity,
            category: rule.category,
            reason: rule.reason,
            op_point: ctx.op,
            decision_engine: 'keyword',
          };
        }
        return { matched: false };
      },
    };
  },
};

registerEngine(keywordEngine);
