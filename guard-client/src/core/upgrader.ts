/**
 * Agent 自升级能力（静默准备模式）
 *
 * 设计原则：不打断用户任务，决策权在用户。
 *
 * 流程：
 *   heartbeat 返回 agent_upgrade → 下载 tgz → SHA256 校验 → openclaw plugins install
 *   （完成，但不 restart gateway；gateway 仍在跑旧代码）
 *
 * 新版本真正生效的时机：
 *   - 用户主动执行 `openclaw gateway restart`
 *   - 用户重启 Mac / openclaw 进程被系统调度重启
 *   - 紧急模式 (urgency='critical') 由 Agent 在空闲时强制 restart（本版本未实现）
 *
 * 每个阶段都上报状态给平台，UI 可见：pending → downloading → verifying → installing → ready
 * 'ready' 表示新文件已准备好，等下次 gateway restart 生效。
 */

import { writeFileSync, mkdirSync, createWriteStream, createReadStream, statSync, existsSync, unlinkSync, readFileSync } from 'fs';
import { createHash } from 'crypto';
import path from 'path';
import os from 'os';
import { spawn } from 'child_process';
import https from 'https';
import http from 'http';

const UPGRADE_WORK_DIR = path.join(os.homedir(), '.openclaw', 'guard-client', 'upgrade');
const INSTALL_STATE_FILE = path.join(UPGRADE_WORK_DIR, 'last-install.json');

export interface AgentUpgradeInstruction {
  target_version: string;
  download_url: string;   // 相对路径，需要和 platformUrl 拼接
  sha256: string;
  urgency?: 'normal' | 'critical';
}

// 已处理或正在处理的版本，防止同一心跳周期内重复触发
const inflightVersions = new Set<string>();

type UpgradeStatus = 'pending' | 'downloading' | 'verifying' | 'installing' | 'ready' | 'success' | 'failed' | 'skipped';

interface InstallState {
  target_version: string;
  installed_at: string;
  sha256: string;
}

async function reportStatus(
  reportUrl: string,
  authHeader: string | undefined,
  status: UpgradeStatus,
  error?: string,
  verifySsl: boolean = true,
): Promise<void> {
  try {
    const body = JSON.stringify({ status, error: error || null });
    await fetchWithNode(reportUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(authHeader ? { Authorization: authHeader } : {}),
      },
      body,
      verifySsl,
    });
  } catch (err: any) {
    console.warn(`[Guard Upgrade] 状态上报失败 (${status}): ${err.message}`);
  }
}

function fetchWithNode(
  url: string,
  opts: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    out?: string;
    verifySsl?: boolean;
    timeoutMs?: number;
  } = {},
): Promise<{ statusCode: number }> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const isHttps = u.protocol === 'https:';
    const lib: typeof http = isHttps ? (https as any) : http;
    const reqOpts: any = {
      method: opts.method || 'GET',
      hostname: u.hostname,
      port: u.port || (isHttps ? 443 : 80),
      path: `${u.pathname}${u.search}`,
      headers: opts.headers || {},
      timeout: opts.timeoutMs || 60000,
    };
    if (isHttps && opts.verifySsl === false) reqOpts.rejectUnauthorized = false;

    const req = lib.request(reqOpts, res => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        fetchWithNode(new URL(res.headers.location, url).toString(), opts).then(resolve, reject);
        return;
      }
      if (status >= 400) {
        const chunks: Buffer[] = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => reject(new Error(`HTTP ${status}: ${Buffer.concat(chunks).toString('utf-8').slice(0, 500)}`)));
        return;
      }
      if (opts.out) {
        const stream = createWriteStream(opts.out);
        res.pipe(stream);
        stream.on('finish', () => stream.close(() => resolve({ statusCode: status })));
        stream.on('error', reject);
      } else {
        res.resume();
        resolve({ statusCode: status });
      }
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('request timeout'));
    });
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

function sha256File(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', chunk => hash.update(chunk as Buffer));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

/** 记录已安装但未重启生效的版本 */
function writeInstallState(state: InstallState): void {
  try {
    if (!existsSync(UPGRADE_WORK_DIR)) mkdirSync(UPGRADE_WORK_DIR, { recursive: true });
    writeFileSync(INSTALL_STATE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });
  } catch (err: any) {
    console.warn(`[Guard Upgrade] 记录 install state 失败: ${err.message}`);
  }
}

/** 读取上次安装记录（如果与当前版本不一致，说明有"待生效"升级） */
export function readPendingInstall(currentVersion: string): InstallState | null {
  try {
    if (!existsSync(INSTALL_STATE_FILE)) return null;
    const state: InstallState = JSON.parse(readFileSync(INSTALL_STATE_FILE, 'utf-8'));
    if (!state?.target_version) return null;
    // 已安装的版本 != 当前进程加载的版本 → 有 pending
    if (state.target_version !== currentVersion) return state;
    // 版本一致（说明已生效），清理 state 文件
    try { unlinkSync(INSTALL_STATE_FILE); } catch {}
    return null;
  } catch {
    return null;
  }
}

/**
 * 执行升级准备：下载 → 校验 → install（写入插件文件），但不 restart gateway
 */
export async function runUpgrade(
  instruction: AgentUpgradeInstruction,
  ctx: { platformUrl: string; authHeader?: string; verifySsl?: boolean; currentVersion: string },
): Promise<void> {
  const { target_version, download_url, sha256: expectedSha } = instruction;

  if (!target_version || target_version === ctx.currentVersion) {
    // 版本号一致，但平台仍设置了 target_version：上报 skipped 让平台清掉
    const reportUrl = `${ctx.platformUrl.replace(/\/$/, '')}/api/v1/terminal/upgrade-status`;
    await reportStatus(reportUrl, ctx.authHeader, 'skipped', 'already at target version', ctx.verifySsl !== false);
    return;
  }

  // 检查是否已有相同版本的 install state，避免重复 install
  const pending = readPendingInstall(ctx.currentVersion);
  if (pending?.target_version === target_version) {
    // 已经 install 过了，只是还没 restart。不重复做，只上报 ready
    const reportUrl = `${ctx.platformUrl.replace(/\/$/, '')}/api/v1/terminal/upgrade-status`;
    await reportStatus(reportUrl, ctx.authHeader, 'ready', undefined, ctx.verifySsl !== false);
    return;
  }

  if (inflightVersions.has(target_version)) return;
  inflightVersions.add(target_version);

  const reportUrl = `${ctx.platformUrl.replace(/\/$/, '')}/api/v1/terminal/upgrade-status`;
  const downloadFullUrl = `${ctx.platformUrl.replace(/\/$/, '')}${download_url}`;
  const verifySsl = ctx.verifySsl !== false;

  console.log(`[Guard Upgrade] 开始准备升级: ${ctx.currentVersion} -> ${target_version}`);

  try {
    // Step 1: 下载
    await reportStatus(reportUrl, ctx.authHeader, 'downloading', undefined, verifySsl);
    if (!existsSync(UPGRADE_WORK_DIR)) mkdirSync(UPGRADE_WORK_DIR, { recursive: true });
    const tgzPath = path.join(UPGRADE_WORK_DIR, `guard-client-${target_version}.tgz`);
    if (existsSync(tgzPath)) unlinkSync(tgzPath);
    await fetchWithNode(downloadFullUrl, {
      method: 'GET',
      headers: ctx.authHeader ? { Authorization: ctx.authHeader } : {},
      out: tgzPath,
      verifySsl,
      timeoutMs: 300000,
    });
    console.log(`[Guard Upgrade] 已下载: ${tgzPath} (${statSync(tgzPath).size} bytes)`);

    // Step 2: 校验 SHA256
    await reportStatus(reportUrl, ctx.authHeader, 'verifying', undefined, verifySsl);
    const actualSha = await sha256File(tgzPath);
    if (actualSha.toLowerCase() !== expectedSha.toLowerCase()) {
      throw new Error(`sha256 不匹配: 期望 ${expectedSha}, 实际 ${actualSha}`);
    }
    console.log(`[Guard Upgrade] SHA256 校验通过`);

    // Step 3: 派生独立进程执行 openclaw plugins install
    // 只 install，不 restart。用户下次 gateway restart 时新代码生效。
    await reportStatus(reportUrl, ctx.authHeader, 'installing', undefined, verifySsl);

    const installLog = path.join(UPGRADE_WORK_DIR, `install-${target_version}.log`);
    const script = `#!/bin/bash
set -e
# 继承父进程 PATH（Agent 由 openclaw gateway 启动，能找到 openclaw 命令）
{
  echo "[$(date)] 开始安装 ${tgzPath}"
  openclaw plugins install "${tgzPath}" --force --dangerously-force-unsafe-install
  echo "[$(date)] 安装完成（未重启 gateway，新版本等待下次 gateway restart 生效）"
} > "${installLog}" 2>&1
`;
    const scriptPath = path.join(UPGRADE_WORK_DIR, `install-${target_version}.sh`);
    writeFileSync(scriptPath, script, { mode: 0o700 });

    // 同步等待 install 完成（不 restart gateway，install 命令很快）
    const installResult = await new Promise<number>((resolve) => {
      const child = spawn('bash', [scriptPath], { stdio: 'ignore' });
      child.on('close', code => resolve(code || 0));
      child.on('error', () => resolve(-1));
      // 60 秒超时
      setTimeout(() => { try { child.kill('SIGKILL'); } catch {} resolve(-2); }, 60000);
    });

    if (installResult !== 0) {
      throw new Error(`install 失败 (exit=${installResult})，详见 ${installLog}`);
    }

    // 记录本次安装，plugin 启动时会对比当前版本，给用户提示
    writeInstallState({
      target_version,
      installed_at: new Date().toISOString(),
      sha256: expectedSha,
    });

    console.log(`[Guard Upgrade] 新版本 ${target_version} 已准备就绪。执行 "openclaw gateway restart" 即可生效。`);
    await reportStatus(reportUrl, ctx.authHeader, 'ready', undefined, verifySsl);
  } catch (err: any) {
    console.error(`[Guard Upgrade] 升级准备失败: ${err.message}`);
    inflightVersions.delete(target_version);
    await reportStatus(reportUrl, ctx.authHeader, 'failed', err.message, ctx.verifySsl !== false);
  }
}
