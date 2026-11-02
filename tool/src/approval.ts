/**
 * Pending approval state for the Kraken CLI interaction loop.
 *
 * When an Ollama-initiated tool call requires explicit user approval, the
 * approval is DEFERRED — stored here — rather than answered inline.
 * The main readline loop checks for a pending approval before dispatching
 * any new command, intercepting 'yes'/'no' before isCommand() is reached.
 *
 * Direct CLI tool invocations (router commands like 'nmap discovery') still
 * use their own inline approvalHandler, which prompts synchronously during
 * the same event-loop turn. The deferred path applies only to Ollama calls.
 */

import type { ToolId } from '@kraken/shared';

/** Outcome of an approval request. 'deferred' means the user has not yet responded. */
export type ApprovalOutcome = 'approved' | 'rejected' | 'deferred';

/** Pending approval bound to a specific tool, function name, and frozen argument set. */
export interface PendingApproval {
  /** Kraken internal tool ID (e.g. 'nmap-discovery'). */
  toolId: ToolId;
  /** Ollama function name used for display (e.g. 'network_discovery'). */
  functionName: string;
  /**
   * Arguments frozen at approval-request time.
   * NEVER replaced or broadened after creation.
   */
  args: Record<string, unknown>;
  /** Human-readable description of what will be executed (target/scope). */
  scope: string;
  /** Expiry timestamp: Date.now() + APPROVAL_TIMEOUT_MS. */
  expiresAt: number;
}

/** Pending approval expires after 5 minutes of inactivity. */
export const APPROVAL_TIMEOUT_MS = 5 * 60 * 1000;

/** Words that confirm a pending approval. */
export const CONFIRM_WORDS = new Set(['yes', 'y', 'approve', 'proceed']);

/** Words that reject a pending approval. */
export const REJECT_WORDS = new Set(['no', 'n', 'deny', 'cancel']);

/** Returns true if the pending approval has passed its expiry time. */
export function isPendingApprovalExpired(pending: PendingApproval): boolean {
  return Date.now() > pending.expiresAt;
}

/**
 * Create a new PendingApproval record.
 * The args are shallow-frozen to prevent external mutation.
 */
export function createPendingApproval(
  toolId: ToolId,
  functionName: string,
  args: Record<string, unknown>,
  scope: string
): PendingApproval {
  return {
    toolId,
    functionName,
    args: Object.freeze({ ...args }) as Record<string, unknown>,
    scope,
    expiresAt: Date.now() + APPROVAL_TIMEOUT_MS
  };
}
