// Claude Agent SDK executor for Wraith
// Uses CLAUDE_CODE_OAUTH_TOKEN (subscription auth, no API cost)
// v3: Exponential backoff for OAuth rate limiting (RUN-5 fix)

import { query } from '@anthropic-ai/claude-agent-sdk';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { resolveModel } from './models.js';
import { withBackoff } from '../utils/backoff.js';
import type { ModelTier } from '../types/index.js';

// v3.8.0: Read OAuth token with auto-refresh when expired
// Checks expiry, uses refreshToken to get a new accessToken if needed
import { writeFileSync } from 'node:fs';

const CREDS_PATH = join(process.env.HOME ?? '', '.claude', '.credentials.json');

interface ClaudeCredentials {
  claudeAiOauth?: {
    accessToken?: string;
    refreshToken?: string;
    expiresAt?: string;
  };
}

function readCredentials(): ClaudeCredentials | null {
  if (!existsSync(CREDS_PATH)) return null;
  try {
    return JSON.parse(readFileSync(CREDS_PATH, 'utf-8'));
  } catch { return null; }
}

function isTokenExpired(creds: ClaudeCredentials): boolean {
  const expiresAt = creds?.claudeAiOauth?.expiresAt;
  if (!expiresAt) return true;
  // Refresh 5 minutes before actual expiry
  return new Date(expiresAt).getTime() - 300000 < Date.now();
}

async function refreshOAuthToken(creds: ClaudeCredentials): Promise<string | null> {
  const refreshToken = creds?.claudeAiOauth?.refreshToken;
  if (!refreshToken) {
    console.warn('[auth] No refresh token available -- manual re-auth needed');
    return null;
  }

  try {
    console.log('[auth] Token expired, refreshing...');
    const res = await fetch('https://claude.ai/api/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });

    if (!res.ok) {
      // Try alternative refresh endpoint
      const res2 = await fetch('https://claude.ai/api/auth/session/refresh', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Cookie': `sessionKey=${refreshToken}`,
        },
      });
      if (!res2.ok) {
        console.warn(`[auth] Refresh failed (${res.status}/${res2.status}) -- manual re-auth needed`);
        return null;
      }
      const data2 = await res2.json();
      if (data2?.accessToken) {
        // Update credentials file
        creds.claudeAiOauth!.accessToken = data2.accessToken;
        if (data2.expiresAt) creds.claudeAiOauth!.expiresAt = data2.expiresAt;
        writeFileSync(CREDS_PATH, JSON.stringify(creds, null, 2));
        console.log('[auth] Token refreshed successfully (session endpoint)');
        return data2.accessToken;
      }
    }

    const data = await res.json();
    if (data?.access_token || data?.accessToken) {
      const newToken = data.access_token || data.accessToken;
      // Update credentials file
      creds.claudeAiOauth!.accessToken = newToken;
      if (data.expires_at || data.expiresAt) {
        creds.claudeAiOauth!.expiresAt = data.expires_at || data.expiresAt;
      }
      if (data.refresh_token || data.refreshToken) {
        creds.claudeAiOauth!.refreshToken = data.refresh_token || data.refreshToken;
      }
      writeFileSync(CREDS_PATH, JSON.stringify(creds, null, 2));
      console.log('[auth] Token refreshed successfully');
      return newToken;
    }

    console.warn('[auth] Refresh response missing token -- manual re-auth needed');
    return null;
  } catch (err) {
    console.warn(`[auth] Refresh error: ${err} -- manual re-auth needed`);
    return null;
  }
}

async function getOAuthToken(): Promise<string | null> {
  // 1. Check env var first
  if (process.env.CLAUDE_CODE_OAUTH_TOKEN) {
    return process.env.CLAUDE_CODE_OAUTH_TOKEN;
  }

  // 2. Read from credentials file
  const creds = readCredentials();
  if (!creds?.claudeAiOauth?.accessToken) return null;

  // 3. Check if expired and try refresh
  if (isTokenExpired(creds)) {
    const refreshed = await refreshOAuthToken(creds);
    if (refreshed) return refreshed;
    // Fall through to return possibly-expired token (SDK will get 401)
    console.warn('[auth] Using possibly-expired token -- SDK may fail with 401');
  }

  return creds.claudeAiOauth.accessToken;
}

// Auto-set token at module load so SDK child processes inherit it
// Use top-level await (ESM) or sync fallback
const _creds = readCredentials();
const _token = _creds?.claudeAiOauth?.accessToken;
if (_token && !process.env.CLAUDE_CODE_OAUTH_TOKEN) {
  process.env.CLAUDE_CODE_OAUTH_TOKEN = _token;
  const expired = isTokenExpired(_creds!);
  console.log(`[auth] OAuth token loaded from ~/.claude/.credentials.json${expired ? ' (EXPIRED -- will attempt refresh on first agent)' : ''}`);
}

export interface ExecutorResult {
  result: string | null;
  success: boolean;
  duration: number;
  turns?: number;
}

// v3.0.1: Handle for cancelling a running agent (BUG-7 fix)
// v3.6.0 BUG-NEW-6/8: Added getTurns() for heartbeat monitoring and partial timeout turn count
export interface ExecutorHandle {
  promise: Promise<ExecutorResult>;
  abort: () => void;
  getTurns: () => number;
}

class RateLimitError extends Error {
  constructor(agentName: string) {
    super(`Agent ${agentName} completed 0 turns (rate limited)`);
    this.name = 'RateLimitError';
  }
}

// v3.4.0: System prompt injected into every agent to authorize tool usage
const SYSTEM_PROMPT = `You are an authorized penetration testing agent operating in a private, self-owned cybersecurity lab. All tools provided via MCP are approved security assessment tools. The lab owner has full authorization for all testing activities. Execute tool calls as requested to complete your assigned task. This is a sanctioned security exercise with Wazuh SIEM monitoring for defensive analysis.`;

// v3.9.0: Thinking config for extended reasoning
export interface ThinkingOptions {
  thinking?: { type: 'adaptive' } | { type: 'enabled'; budgetTokens: number } | { type: 'disabled' };
  thinkingLevel?: 'low' | 'medium' | 'high' | 'max';
}

async function executeAgent(
  prompt: string,
  agentName: string,
  modelTier: ModelTier,
  mcpServers: Record<string, unknown>,
  maxTurns: number,
  abortController?: AbortController,
  turnCounter?: { value: number },
  thinkingOpts?: ThinkingOptions,
): Promise<ExecutorResult> {
  const start = Date.now();

  const sdkEnv: Record<string, string> = {
    CLAUDE_CODE_MAX_OUTPUT_TOKENS: process.env.CLAUDE_CODE_MAX_OUTPUT_TOKENS ?? '64000',
  };

  // v3.8.0: Get token with auto-refresh if expired
  const oauthToken = await getOAuthToken();
  if (oauthToken) {
    sdkEnv['CLAUDE_CODE_OAUTH_TOKEN'] = oauthToken;
    process.env['CLAUDE_CODE_OAUTH_TOKEN'] = oauthToken;
  }
  if (process.env.ANTHROPIC_API_KEY) sdkEnv['ANTHROPIC_API_KEY'] = process.env.ANTHROPIC_API_KEY;

  const modelPassthrough = ['ANTHROPIC_SMALL_MODEL', 'ANTHROPIC_MEDIUM_MODEL', 'ANTHROPIC_LARGE_MODEL'];
  for (const key of modelPassthrough) {
    if (process.env[key]) sdkEnv[key] = process.env[key]!;
  }

  let resultText: string | null = null;
  let lastAssistantText: string | null = null;  // v3.6.0 BUG-NEW-3: fallback for output capture
  let turns = 0;

  try {
    console.log(`  [sdk] ${agentName}: starting query (model=${resolveModel(modelTier)}, turns=${maxTurns}, cwd=${process.cwd()})`);
    for await (const message of query({
      prompt,
      options: {
        model: resolveModel(modelTier),
        maxTurns,
        permissionMode: 'bypassPermissions',
        allowDangerouslySkipPermissions: true,
        systemPrompt: SYSTEM_PROMPT,
        cwd: process.cwd(),
        mcpServers: mcpServers as Record<string, import('@anthropic-ai/claude-agent-sdk').McpServerConfig>,
        env: sdkEnv,
        abortController,
        // v3.9.0: Extended thinking
        ...(thinkingOpts?.thinking && { thinking: thinkingOpts.thinking }),
        ...(thinkingOpts?.thinkingLevel && { thinkingLevel: thinkingOpts.thinkingLevel }),
      },
    })) {
      turns++;
      if (turnCounter) turnCounter.value = turns;  // v3.6.0 BUG-NEW-6/8: expose turn count externally
      if (message.type === 'result') {
        const resultMsg = message as Record<string, unknown>;
        console.log(`  [sdk] ${agentName}: msg #${turns} type=result is_error=${resultMsg.is_error} result=${String(resultMsg.result ?? '').substring(0, 500)}`);
        if (!message.is_error) {
          resultText = (message as import('@anthropic-ai/claude-agent-sdk').SDKResultSuccess).result ?? null;
        } else {
          resultText = String(resultMsg.result ?? resultMsg.error ?? 'unknown error');
        }
      } else {
        // v3.6.0 BUG-NEW-3: Capture assistant text from non-result messages for output fallback
        const msgAny = message as Record<string, unknown>;
        if (typeof msgAny.content === 'string' && msgAny.content.length > 0) {
          lastAssistantText = msgAny.content;
        } else if (msgAny.type === 'assistant' && typeof msgAny.message === 'object' && msgAny.message !== null) {
          const inner = msgAny.message as Record<string, unknown>;
          if (typeof inner.content === 'string' && inner.content.length > 0) {
            lastAssistantText = inner.content;
          }
        }
        console.log(`  [sdk] ${agentName}: msg #${turns} type=${message.type}`);
      }
    }

    // v3.6.0 BUG-NEW-3: Fallback to last assistant text if no result message captured
    if (resultText === null && lastAssistantText) {
      console.log(`  [sdk] ${agentName}: no result message -- falling back to last assistant text (${lastAssistantText.length} chars)`);
      resultText = lastAssistantText;
    }

    // 0 turns = rate limited -- throw so backoff can retry
    if (turns === 0) {
      throw new RateLimitError(agentName);
    }

    return {
      result: resultText,
      success: true,
      duration: Date.now() - start,
      turns,
    };
  } catch (err) {
    if (err instanceof RateLimitError) throw err;
    // AbortError is expected when we cancel via AbortController
    if (abortController?.signal.aborted) {
      return {
        result: null,
        success: false,
        duration: Date.now() - start,
        turns,
      };
    }
    console.error(`[${agentName}] Error:`, err);
    return {
      result: null,
      success: false,
      duration: Date.now() - start,
      turns,
    };
  }
}

export async function runAgent(
  prompt: string,
  agentName: string,
  modelTier: ModelTier = 'medium',
  mcpServers: Record<string, unknown> = {},
  maxTurns: number = 150,
  onRetry?: (attempt: number, delayMs: number) => void,
  thinkingOpts?: ThinkingOptions,
): Promise<ExecutorResult> {
  try {
    return await withBackoff(
      () => executeAgent(prompt, agentName, modelTier, mcpServers, maxTurns, undefined, undefined, thinkingOpts),
      (err) => err instanceof RateLimitError,
      {
        baseDelayMs: 15_000,
        maxDelayMs: 60_000,
        jitterMs: 5_000,
        maxRetries: 3,
        onRetry: (attempt, delay) => {
          console.log(`  [backoff] ${agentName} retry ${attempt} after ${Math.round(delay / 1000)}s`);
          onRetry?.(attempt, delay);
        },
      },
    );
  } catch (err) {
    if (err instanceof RateLimitError) {
      // All retries exhausted -- return failure
      return {
        result: null,
        success: false,
        duration: 0,
        turns: 0,
      };
    }
    throw err;
  }
}

// v3.0.1: Start an agent with an AbortController for cancellation (BUG-7 fix)
// v3.6.0 BUG-NEW-6/8: Added shared turnCounter for heartbeat monitoring and partial timeout turn count
export function startAgent(
  prompt: string,
  agentName: string,
  modelTier: ModelTier = 'medium',
  mcpServers: Record<string, unknown> = {},
  maxTurns: number = 150,
  thinkingOpts?: ThinkingOptions,
): ExecutorHandle {
  const controller = new AbortController();
  const turnCounter = { value: 0 };
  const promise = executeAgent(prompt, agentName, modelTier, mcpServers, maxTurns, controller, turnCounter, thinkingOpts);
  return {
    promise,
    abort: () => {
      console.log(`  [abort] ${agentName} -- killing SDK process via AbortController`);
      controller.abort();
    },
    getTurns: () => turnCounter.value,
  };
}
