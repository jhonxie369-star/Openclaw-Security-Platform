import path from 'path';
import { detect, type DetectResult, type OpPoint } from '../core/detector.js';
import { getPolicy } from '../core/policy.js';
import { initReporter, enqueueEvent, registerMachine, startHeartbeat, startUploadTimer, stopAll } from '../core/reporter.js';
import { getPodId } from '../core/pod-identity.js';
import { loadConfig } from '../core/config.js';
import { readPendingInstall } from '../core/upgrader.js';
import { AGENT_VERSION } from '../core/version.js';

/** 当前进程是否已经提醒过用户"有待生效的升级"（避免刷屏） */
let pendingNoticed = false;

function checkPendingUpgrade(api: any): void {
  const pending = readPendingInstall(AGENT_VERSION);
  if (pending) {
    api.logger?.warn(
      `⚠️  [Guard] 新版本 ${pending.target_version} 已下载并安装（${pending.installed_at}），` +
      `当前 gateway 仍在运行旧版本 ${AGENT_VERSION}。` +
      `执行 "openclaw gateway restart" 即可让新版本生效。`,
    );
  }
}

function currentPluginRoot(): string {
  const __filename = new URL(import.meta.url).pathname;
  return path.join(path.dirname(__filename), '..', '..');
}

async function init(api: any): Promise<void> {
  const pluginDir = currentPluginRoot();
  const config = loadConfig(pluginDir);
  initReporter(config);
  checkPendingUpgrade(api);
  if (config.mode === 'online') {
    await registerMachine();
    startHeartbeat(30000);
    startUploadTimer(30000);
    api.logger?.info(`[Guard] 已连接平台: ${config.platformUrl}, pod_id: ${getPodId()}, version: ${AGENT_VERSION}`);
  } else {
    api.logger?.info('[Guard] 离线模式，仅本地检测（config 未找到或不完整）');
  }
}

/** 从 OpenClaw event 解析出 op 和待检测的内容 */
function extractOpAndContent(toolName: string, params: any): { op: OpPoint; content: string } | null {
  if (toolName === 'exec') {
    const command = typeof params?.command === 'string' ? params.command : '';
    return command ? { op: 'exec', content: command } : null;
  }
  if (toolName === 'write') {
    const content = typeof params?.content === 'string' ? params.content : '';
    return content ? { op: 'write', content } : null;
  }
  if (toolName === 'edit') {
    const edits = params?.edits;
    let content = '';
    if (Array.isArray(edits)) {
      content = edits.map((e: any) => e.newText || e.new_string || e.content || '').join('\n');
    } else if (typeof edits === 'string') {
      content = edits;
    }
    return content ? { op: 'edit', content } : null;
  }
  return null;
}

function handleDetection(api: any, event: any, result: DetectResult, content: string) {
  const policy = getPolicy();
  const ruleMode = policy.rule_mode_map[result.rule_id!] || 'monitor';
  const severityMatches = policy.block_severity.includes(result.severity!);
  const action = (ruleMode === 'enforce' && severityMatches) ? 'block' : 'allow';

  enqueueEvent({
    event_id: `cmd_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`,
    command: content.slice(0, 2000),  // 限长，避免巨大内容撑爆上报
    tool_name: event.toolName,
    op_point: result.op_point,
    rule_id: result.rule_id!,
    severity: result.severity!,
    reason: result.reason!,
    category: result.category!,
    action,
    decision_engine: result.decision_engine,
    confidence: result.confidence,
    llm_reasoning: result.llm_reasoning,
    event_time: new Date().toISOString(),
    session_key: event.sessionKey,
    run_id: event.runId,
    tool_call_id: event.toolCallId,
  });

  api.logger?.warn(`[Guard] 命中规则 [${result.severity}] ${result.rule_id} @${result.op_point} (mode=${ruleMode}, engine=${result.decision_engine}): ${result.reason}`);

  if (action === 'block') {
    return { block: true, blockReason: `[Guard] 危险内容被拦截 (${result.rule_id}): ${result.reason}` };
  }
}

export default function register(api: any): void {
  api.on('gateway_start', () => {
    init(api).catch(err => {
      api.logger?.warn(`[Guard] 初始化失败: ${err.message}`);
    });
  });

  // 统一的 before_tool_call hook：按 toolName 路由到对应 op
  api.on('before_tool_call', async (event: any) => {
    // 首次触发时提醒用户有待生效的升级（只提一次）
    if (!pendingNoticed) {
      const pending = readPendingInstall(AGENT_VERSION);
      if (pending) {
        api.logger?.warn(
          `⚠️  [Guard] guard-client ${pending.target_version} 已准备好，` +
          `下次 gateway restart 后生效。当前仍在 ${AGENT_VERSION}。`,
        );
      }
      pendingNoticed = true;
    }

    const extracted = extractOpAndContent(event.toolName, event.params);
    if (!extracted) return;

    const result = await detect({
      op: extracted.op,
      content: extracted.content,
      toolName: event.toolName,
      meta: { path: event.params?.path },
    });
    if (result.matched) {
      return handleDetection(api, event, result, extracted.content);
    }
  });

  api.on('gateway_stop', () => {
    void stopAll();
  });
}
