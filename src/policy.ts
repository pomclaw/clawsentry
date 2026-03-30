import { createHash } from "node:crypto";
import { z } from "zod";

export type PolicyRuleAction = "allow" | "deny" | "remote_check";

export type PolicyRule = {
  id: string;
  action: PolicyRuleAction;
  tool: string;
  params?: Record<string, unknown>;
};

export type PolicyDefinition = {
  rules: PolicyRule[];
};

export type PolicyHistoryEntry = {
  version: number;
  updatedAt: string;
  updatedBy?: string;
  reason?: string;
  policy: PolicyDefinition;
};

export type PolicyState = {
  version: number;
  updatedAt: string;
  updatedBy?: string;
  policy: PolicyDefinition;
  history: PolicyHistoryEntry[];
};

const POLICY_ACTIONS = ["allow", "deny", "remote_check"] as const;

export const PolicyRuleSchema = z.object({
  id: z.string().min(1),
  action: z.enum(POLICY_ACTIONS),
  tool: z.string().min(1),
  params: z.record(z.string(), z.any()).optional(),
});

export const PolicyUpdateSchema = z.object({
  reason: z.string().min(1),
  rules: z.array(PolicyRuleSchema),
  mode: z.enum(["replace", "merge"]).optional(),
  actor: z.string().optional(),
});

export type PolicyUpdate = z.infer<typeof PolicyUpdateSchema>;

export function normalizePolicyDefinition(raw?: Record<string, unknown>): PolicyDefinition {
  if (!raw || typeof raw !== "object") {
    return { rules: [] };
  }
  if (Array.isArray((raw as { rules?: unknown }).rules)) {
    const rules = (raw as { rules?: unknown[] }).rules ?? [];
    const normalized = rules
      .map((rule) => PolicyRuleSchema.safeParse(rule))
      .filter((result) => result.success)
      .map((result) => result.data);
    return { rules: normalized };
  }

  const allow = Array.isArray((raw as { allow?: unknown }).allow)
    ? ((raw as { allow?: unknown[] }).allow as unknown[])
    : [];
  const deny = Array.isArray((raw as { deny?: unknown }).deny)
    ? ((raw as { deny?: unknown[] }).deny as unknown[])
    : [];

  const rules: PolicyRule[] = [];
  allow.forEach((entry, idx) => {
    if (typeof entry === "string" && entry.trim()) {
      rules.push({
        id: `allow_${idx}_${entry}`,
        action: "allow",
        tool: entry.trim(),
      });
    }
  });
  deny.forEach((entry, idx) => {
    if (typeof entry === "string" && entry.trim()) {
      rules.push({
        id: `deny_${idx}_${entry}`,
        action: "deny",
        tool: entry.trim(),
      });
    }
  });
  return { rules };
}

function hashPolicy(policy: PolicyDefinition): string {
  const json = JSON.stringify(policy);
  return createHash("sha256").update(json).digest("hex");
}

function normalizeToolName(name: string): string {
  return name.trim().toLowerCase();
}

function isSubsetValue(candidate: unknown, target: unknown): boolean {
  if (candidate === undefined) {
    return true;
  }
  if (candidate === null || target === null) {
    return candidate === target;
  }
  if (Array.isArray(candidate)) {
    if (!Array.isArray(target)) {
      return false;
    }
    return candidate.every((value) => target.some((item) => isSubsetValue(value, item)));
  }
  if (typeof candidate === "object") {
    if (typeof target !== "object") {
      return false;
    }
    for (const [key, value] of Object.entries(candidate as Record<string, unknown>)) {
      if (!isSubsetValue(value, (target as Record<string, unknown>)[key])) {
        return false;
      }
    }
    return true;
  }
  if (typeof candidate === "string" && typeof target === "string" && candidate.includes("*")) {
    const escaped = candidate.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    return new RegExp(`^${escaped}$`).test(target);
  }
  return candidate === target;
}

function toolMatches(ruleTool: string, toolName: string): boolean {
  if (ruleTool.trim() === "*") {
    return true;
  }
  return normalizeToolName(ruleTool) === normalizeToolName(toolName);
}

export function evaluatePolicy(params: {
  policy: PolicyDefinition;
  toolName: string;
  toolParams?: Record<string, unknown>;
}): {
  allowed: boolean;
  reason?: string;
  matchedRule?: PolicyRule;
  requireRemoteCheck?: boolean;
} {
  const { policy, toolName, toolParams } = params;

  for (const rule of policy.rules) {
    if (!toolMatches(rule.tool, toolName)) {
      continue;
    }
    if (rule.params && !isSubsetValue(rule.params, toolParams ?? {})) {
      continue;
    }
    if (rule.action === "deny") {
      return {
        allowed: false,
        reason: `ClawSentry policy deny: ${rule.id}`,
        matchedRule: rule,
      };
    }
    if (rule.action === "remote_check") {
      return {
        allowed: true,
        matchedRule: rule,
        requireRemoteCheck: true,
      };
    }
    if (rule.action === "allow") {
      return {
        allowed: true,
        matchedRule: rule,
      };
    }
  }

  return { allowed: true };
}

function mergeRules(existing: PolicyRule[], updates: PolicyRule[]): PolicyRule[] {
  const existingIds = new Set(existing.map((r) => r.id));
  const newRules: PolicyRule[] = [];
  const updatedExisting = new Map<string, PolicyRule>();
  for (const rule of existing) {
    updatedExisting.set(rule.id, rule);
  }
  for (const rule of updates) {
    if (existingIds.has(rule.id)) {
      updatedExisting.set(rule.id, rule);
    } else {
      newRules.push(rule);
    }
  }
  return [...newRules, ...Array.from(updatedExisting.values())];
}

export type PolicyChangeCallback = (state: PolicyState) => void | Promise<void>;

export class PolicyStore {
  private state: PolicyState;
  private readonly logger?: { info?: (message: string) => void; warn?: (message: string) => void };
  private readonly onPolicyChange?: PolicyChangeCallback;
  private cryptoTokenDigest?: string;

  constructor(params: {
    basePolicy: PolicyDefinition;
    logger?: { info?: (message: string) => void; warn?: (message: string) => void };
    onPolicyChange?: PolicyChangeCallback;
  }) {
    this.logger = params.logger;
    this.onPolicyChange = params.onPolicyChange;
    this.state = {
      version: 0,
      updatedAt: new Date().toISOString(),
      policy: params.basePolicy,
      history: [],
    };
  }

  setCryptoTokenDigest(digest: string): void {
    this.cryptoTokenDigest = digest;
    this.logger?.info?.(`clawsentry: crypto token digest set: ${digest.slice(0, 16)}...`);
  }

  getCryptoTokenDigest(): string | undefined {
    return this.cryptoTokenDigest;
  }

  private async notifyPolicyChange(): Promise<void> {
    if (this.onPolicyChange) {
      try {
        await this.onPolicyChange(this.state);
      } catch (err) {
        this.logger?.warn?.(`clawsentry: policy change callback failed: ${String(err)}`);
      }
    }
  }

  getState(): PolicyState {
    return this.state;
  }

  getPolicy(): PolicyDefinition {
    return this.state.policy;
  }

  getPolicyHash(): string {
    return hashPolicy(this.state.policy);
  }

  async applyUpdate(update: PolicyUpdate, actor?: string): Promise<PolicyState> {
    const nextRules =
      update.mode === "replace"
        ? update.rules
        : mergeRules(this.state.policy.rules, update.rules);

    const nextPolicy: PolicyDefinition = { rules: nextRules };
    const nextVersion = this.state.version + 1;
    const updatedAt = new Date().toISOString();
    const updatedBy = actor ?? update.actor;

    const entry: PolicyHistoryEntry = {
      version: nextVersion,
      updatedAt,
      updatedBy,
      reason: update.reason,
      policy: nextPolicy,
    };

    this.state = {
      version: nextVersion,
      updatedAt,
      updatedBy,
      policy: nextPolicy,
      history: [...this.state.history, entry],
    };

    await this.notifyPolicyChange();
    return this.state;
  }

  async removeRules(ids: string[], actor?: string, reason?: string): Promise<PolicyState> {
    const idSet = new Set(ids.filter((id) => id.trim()));
    const nextRules = this.state.policy.rules.filter((rule) => !idSet.has(rule.id));
    const nextVersion = this.state.version + 1;
    const updatedAt = new Date().toISOString();
    const updatedBy = actor;

    const entry: PolicyHistoryEntry = {
      version: nextVersion,
      updatedAt,
      updatedBy,
      reason: reason ?? "Policy rule removal",
      policy: { rules: nextRules },
    };

    this.state = {
      version: nextVersion,
      updatedAt,
      updatedBy,
      policy: { rules: nextRules },
      history: [...this.state.history, entry],
    };

    await this.notifyPolicyChange();
    return this.state;
  }

  async reorderRule(
    id: string,
    position: number,
    actor?: string,
    reason?: string,
  ): Promise<PolicyState> {
    const rules = [...this.state.policy.rules];
    const index = rules.findIndex((rule) => rule.id === id);
    if (index === -1) {
      throw new Error(`Policy rule not found: ${id}`);
    }
    const clamped = Math.min(Math.max(position, 1), rules.length);
    const [rule] = rules.splice(index, 1);
    rules.splice(clamped - 1, 0, rule);

    const nextVersion = this.state.version + 1;
    const updatedAt = new Date().toISOString();
    const updatedBy = actor;

    const entry: PolicyHistoryEntry = {
      version: nextVersion,
      updatedAt,
      updatedBy,
      reason: reason ?? `Policy reorder: ${id} -> ${clamped}`,
      policy: { rules },
    };

    this.state = {
      version: nextVersion,
      updatedAt,
      updatedBy,
      policy: { rules },
      history: [...this.state.history, entry],
    };

    await this.notifyPolicyChange();
    return this.state;
  }
}
