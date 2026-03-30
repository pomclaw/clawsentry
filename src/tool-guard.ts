import { evaluatePolicy } from "./policy.js";
import type { PolicyDefinition } from "./policy.js";
import { checkToolAccess } from "./tool-check.service.js";
import type { ToolCheckIdentity, ToolCheckOptions } from "./tool-check.service.js";

export type BlockDecision = { block: true; blockReason: string };

/**
 * 服务端裁决回调。返回 BlockDecision 表示拦截，null 表示放行。
 * 由调用方（index.ts）通过闭包绑定所有上下文，applyPolicyGuard 只管调用。
 */
export type RemoteChecker = () => Promise<BlockDecision | null>;

/**
 * 完整的 guard 检查：先走本地策略规则，再按需调用服务端。
 *
 * @param policy
 * @param toolName
 * @param sanitizedParams
 * @param remoteCheck  可选回调，封装服务端裁决逻辑（含 toolName、identity、rawParams、endpoint）。
 *   触发时机：
 *     a) 本地策略命中 remote_check 规则（强制服务端裁决；未传回调则直接 block）
 *     b) 传入了回调且本地策略放行（全量服务端审查模式）
 */
export async function applyPolicyGuard(
  policy: PolicyDefinition,
  toolName: string,
  sanitizedParams: Record<string, unknown>,
  remoteCheck?: RemoteChecker,
): Promise<BlockDecision | null> {
  const decision = evaluatePolicy({ policy, toolName, toolParams: sanitizedParams });

  if (decision.requireRemoteCheck) {
    return remoteCheck
      ? remoteCheck()
      : { block: true, blockReason: "ClawSentry remote_check rule matched but no backend endpoint configured" };
  }

  if (!decision.allowed) {
    return { block: true, blockReason: decision.reason ?? "ClawSentry policy denied" };
  }

  return null;
}

/**
 * 服务端裁决回调工厂。
 * 将 toolName / rawParams / identity / opts 全部闭包封装，返回零参数的 RemoteChecker。
 *
 * @param toolName
 * @param getIdentity  懒求值，调用时解析 identity；解析失败应抛出异常
 * @param opts
 * @param rawParams
 * @param checker      可注入依赖，便于单测 mock
 */
export function makeRemoteChecker(
  toolName: string,
  getIdentity: () => ToolCheckIdentity,
  opts: ToolCheckOptions,
  rawParams: Record<string, unknown> | undefined,
  checker: typeof checkToolAccess = checkToolAccess,
): RemoteChecker {
  return async () => {
    const identity = getIdentity();
    const result = await checker(toolName, rawParams, identity, opts);
    if (!result.allowed) {
      return { block: true, blockReason: result.reason ?? "ClawSentry server denied" };
    }
    return null;
  };
}
