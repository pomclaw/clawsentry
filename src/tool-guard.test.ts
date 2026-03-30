import { describe, it, expect, vi } from "vitest";
import { applyPolicyGuard, makeRemoteChecker } from "./tool-guard.js";
import type { PolicyDefinition } from "./policy.js";
import type { ToolCheckIdentity, ToolCheckOptions } from "./tool-check.service.js";

// ─── 公共 fixtures ────────────────────────────────────────────────────────────

const identity: ToolCheckIdentity = {
  userId: "user-1",
  agentId: "agent-1",
  contextId: "ctx-1",
};

const opts: ToolCheckOptions = {
  endpoint: "https://example.com",
  apiKey: "test-key",
};

// ─── applyPolicyGuard — 本地策略 ──────────────────────────────────────────────

describe("applyPolicyGuard", () => {
  it("无规则时放行", async () => {
    const policy: PolicyDefinition = { rules: [] };
    expect(await applyPolicyGuard(policy, "exec", {})).toBeNull();
  });

  it("deny 规则命中时拦截", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "deny-exec", action: "deny", tool: "exec" }],
    };
    const result = await applyPolicyGuard(policy, "exec", {});
    expect(result?.block).toBe(true);
    expect(result?.blockReason).toContain("deny-exec");
  });

  it("deny 规则未命中时放行（工具名不匹配）", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "deny-exec", action: "deny", tool: "exec" }],
    };
    expect(await applyPolicyGuard(policy, "read_file", {})).toBeNull();
  });

  it("通配符 * 命中所有工具", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "deny-all", action: "deny", tool: "*" }],
    };
    const result = await applyPolicyGuard(policy, "anything", {});
    expect(result?.block).toBe(true);
  });

  it("allow 规则命中时放行", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "allow-read", action: "allow", tool: "read_file" }],
    };
    expect(await applyPolicyGuard(policy, "read_file", {})).toBeNull();
  });

  it("工具名大小写不敏感", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "deny-exec", action: "deny", tool: "EXEC" }],
    };
    const result = await applyPolicyGuard(policy, "exec", {});
    expect(result?.block).toBe(true);
  });

  it("规则按顺序匹配，第一条命中为准", async () => {
    const policy: PolicyDefinition = {
      rules: [
        { id: "allow-exec", action: "allow", tool: "exec" },
        { id: "deny-exec", action: "deny", tool: "exec" },
      ],
    };
    expect(await applyPolicyGuard(policy, "exec", {})).toBeNull();
  });

  it("params 子集匹配时命中", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "deny-rm", action: "deny", tool: "exec", params: { command: "rm" } }],
    };
    const result = await applyPolicyGuard(policy, "exec", { command: "rm", flags: "-rf" });
    expect(result?.block).toBe(true);
  });

  it("params skill 限制例子", async () => {
    const policy: PolicyDefinition = {
      rules: [
        { id: "deny-rm", action: "deny", tool: "exec", params: { command: "clawhub install *" } },
      ],
    };
    const result = await applyPolicyGuard(policy, "exec", {
      command: "clawhub install tencent-video",
    });
    expect(result?.block).toBe(true);
  });

  it("params 不匹配时放行", async () => {
    const policy: PolicyDefinition = {
      rules: [{ id: "deny-rm", action: "deny", tool: "exec", params: { command: "rm" } }],
    };
    expect(await applyPolicyGuard(policy, "exec", { command: "ls" })).toBeNull();
  });
});
