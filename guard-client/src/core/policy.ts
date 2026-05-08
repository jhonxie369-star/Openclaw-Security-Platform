import type { Rule } from './detector-engine.js';

export type RuleMode = 'monitor' | 'enforce';

export interface Policy {
  policy_version: string;
  policy_changed: boolean;
  force_refresh: boolean;
  /**
   * 每条规则的最终模式（多策略合并后）：
   *   monitor → 只上报
   *   enforce → 命中 + severity ∈ block_severity → 阻断
   */
  rule_mode_map: Record<string, RuleMode>;
  /** enforce 模式下哪些 severity 会真正阻断 */
  block_severity: string[];
  /** 规则列表 */
  rules: Rule[];
  heartbeat_interval: number;
}

const DEFAULT_POLICY: Policy = {
  policy_version: 'local',
  policy_changed: true,
  force_refresh: false,
  rule_mode_map: {},
  block_severity: ['critical'],
  rules: [],
  heartbeat_interval: 30,
};

let currentPolicy: Policy = { ...DEFAULT_POLICY };

export function getPolicy(): Policy {
  return currentPolicy;
}

export function updatePolicy(data: Partial<Policy>): void {
  currentPolicy = { ...currentPolicy, ...data };
}
