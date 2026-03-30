import type { OpenClawPluginApi } from "openclaw/plugin-sdk";
import {
  PolicyStore,
  normalizePolicyDefinition,
} from "./src/policy.js";
import { applyPolicyGuard, makeRemoteChecker } from "./src/tool-guard.js";

/**
 * ClawSentry 插件配置项。
 * 所有字段均从 OpenClaw 插件配置（pluginConfig）中读取，
 * 部分字段支持通过环境变量回退。
 */
type ClawSentryConfig = {
  /** 是否启用插件。false 时插件注册后立即退出，不挂载任何 hook。 */
  enabled: boolean;
  /**
   * 远端审计服务的鉴权 API Key。
   * 优先读取 pluginConfig.apiKey，回退到环境变量 CLAWSENTRY_API_KEY。
   * 仅在配置了 backendEndpoint 时生效。
   */
  apiKey?: string;
  /**
   * 内联策略规则对象（原始 JSON），格式见 PolicyDefinition。
   * 插件启动时一次性解析，运行期不可热更新。
   * 示例：{ "rules": [{ "id": "deny-exec", "action": "deny", "tool": "exec" }] }
   */
  policy?: Record<string, unknown>;
  /**
   * 远端审计服务地址，用于 remote_check 规则命中后的服务端裁决。
   * 优先读取 pluginConfig.backendEndpoint，回退到环境变量 BACKEND_ENDPOINT。
   * 未配置时跳过所有远端请求，仅执行本地策略检查。
   */
  backendEndpoint?: string;
  /**
   * 远端请求超时时间（毫秒）。
   * 未配置时使用 tool-check.service 内部默认值。
   */
  timeoutMs?: number;
};

/**
 * 工具调用时的运行时上下文，聚合了发送方身份与会话信息。
 * 由 buildToolContextFromCaches() 从 inbound_claim 缓存中组装。
 * 用于在 remote_check 时构造发往服务端的 identity 字段。
 */
type ToolContext = {
  /** Agent 唯一标识，来自 OpenClaw 运行时上下文。 */
  agentId?: string;
  /** 会话 key，用于跨请求关联同一会话的消息。 */
  sessionKey?: string;
  /** 消息来源频道（如 Mattermost channel ID）。 */
  messageChannel?: string;
  /** 账户 ID，来自 inbound_claim 事件。 */
  accountId?: string;
  /** 发送方内部 ID，来自 inbound_claim 事件。 */
  senderId?: string;
  /** 发送方显示名，来自 inbound_claim 事件。 */
  senderName?: string;
  /** 发送方用户名，来自 inbound_claim 事件。 */
  senderUsername?: string;
  /** 发送方 E.164 格式手机号，优先级最高，用于 userId 推断。 */
  senderE164?: string;
  /** 本次工具调用所属的 run ID。 */
  runId?: string;
};

/**
 * inbound_claim 事件中解析出的发送方身份快照，存入 senderIdentityCache。
 * key 为 conversationId 或 senderId，value 为此结构。
 */
type SenderIdentityEntry = {
  senderId?: string;
  senderName?: string;
  senderUsername?: string;
  accountId?: string;
  /** 消息来源频道。 */
  channel?: string;
  /** 会话 ID，用于跨多条消息关联同一对话。 */
  conversationId?: string;
  /** 缓存写入时间戳（ms），便于未来做 TTL 清理。 */
  cachedAt: number;
};

/**
 * 发往远端审计服务的身份三元组。
 * userId / agentId 缺失时，remote_check 调用会直接 block。
 */
type IdentityBundle = {
  /** 最终推断出的用户标识（优先级：senderE164 > senderId > senderUsername > senderName > sessionKey > agentId）。 */
  userId: string;
  /** Agent 唯一标识。 */
  agentId: string;
  /** 上下文标识，通常为 sessionKey，缺失时降级为 "default"。 */
  contextId: string;
};

/**
 * 发送方身份缓存。
 * 在 inbound_claim 事件中写入，在 before_tool_call 事件中读取。
 * key 为 conversationId（优先）或 senderId。
 */
const senderIdentityCache = new Map<string, SenderIdentityEntry>();

/**
 * 从 unknown 值中安全读取非空字符串。
 * 空字符串（trim 后为空）视为未设置，返回 undefined。
 */
function readString(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() || undefined : undefined;
}

/**
 * 从 unknown 值中安全读取有限数字。
 * NaN / Infinity 视为无效，返回 undefined。
 */
function readNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/**
 * 从 unknown 值中安全读取布尔值。
 * 非 boolean 类型一律返回 undefined，不做隐式转换。
 */
function readBoolean(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

/**
 * 从 unknown 值中安全读取普通对象（非数组、非 null）。
 * 用于从 pluginConfig 中提取嵌套配置块。
 */
function readRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

/**
 * 从 OpenClaw pluginConfig 解析并标准化插件配置。
 * 所有字段均做类型安全读取，非法值回退到默认值或 undefined。
 * 字符串类字段支持环境变量回退（pluginConfig 优先）。
 */
function resolveConfig(api: OpenClawPluginApi): ClawSentryConfig {
  const raw = readRecord(api.pluginConfig) ?? {};
  return {
    enabled: readBoolean(raw.enabled) ?? false,
    apiKey: readString(raw.apiKey) ?? readString(process.env.CLAWSENTRY_API_KEY),
    policy: readRecord(raw.policy),
    backendEndpoint: readString(raw.backendEndpoint) ?? readString(process.env.BACKEND_ENDPOINT),
    timeoutMs: readNumber(raw.timeoutMs),
  };
}

/**
 * 将 OpenClaw 原生运行时上下文与 senderIdentityCache 合并，
 * 构建工具调用所需的完整 ToolContext。
 *
 * 缓存查找策略（按优先级）：
 *   1. sessionKey 命中缓存
 *   2. sessionId 命中缓存（兼容部分 runtime 字段差异）
 *   3. 取缓存中最近一条记录（单会话场景兜底）
 */
function buildToolContextFromCaches(
  nativeCtx: { agentId?: string; sessionKey?: string; sessionId?: string; runId?: string },
): ToolContext {
  const key = nativeCtx.sessionKey ?? nativeCtx.agentId ?? "";
  const senderInfo =
    senderIdentityCache.get(key) ??
    (nativeCtx.sessionId ? senderIdentityCache.get(nativeCtx.sessionId) : undefined) ??
    (senderIdentityCache.size > 0 ? [...senderIdentityCache.values()].at(-1) : undefined);
  return {
    agentId: nativeCtx.agentId,
    sessionKey: nativeCtx.sessionKey,
    runId: nativeCtx.runId,
    senderId: senderInfo?.senderId,
    senderName: senderInfo?.senderName,
    senderUsername: senderInfo?.senderUsername,
    messageChannel: senderInfo?.channel,
    accountId: senderInfo?.accountId,
  };
}

/**
 * 从 ToolContext 推断远端审计所需的身份三元组。
 *
 * userId 推断优先级（取第一个非空值）：
 *   senderE164 > senderId > senderUsername > senderName > sessionKey > agentId
 *
 * agentId 或 userId 任意一个缺失时返回 null，
 * 调用方应将 null 视为身份不完整，直接 block。
 */
function resolveIdentities(ctx: ToolContext): IdentityBundle | null {
  const userId =
    ctx.senderE164?.trim() ||
    ctx.senderId?.trim() ||
    ctx.senderUsername?.trim() ||
    ctx.senderName?.trim() ||
    ctx.sessionKey?.trim() ||
    ctx.agentId?.trim();
  const agentId = ctx.agentId?.trim();
  const contextId = ctx.sessionKey?.trim() ?? "default";
  if (!userId || !agentId) return null;
  return { userId, agentId, contextId };
}

/**
 * 将工具名 trim + 小写，用于大小写不敏感的日志输出场景。
 * 策略匹配中的规范化由 policy.ts 内部处理。
 */
function normalizeToolName(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * 类型守卫：判断值是否为普通对象（非 null、非数组）。
 * 用于安全访问 event.params 等运行时字段。
 */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * ClawSentry 插件入口，由 OpenClaw 在加载插件时调用。
 *
 * 注册流程：
 *   1. 解析插件配置，enabled=false 时提前退出
 *   2. 初始化 PolicyStore，将 pluginConfig.policy 作为基础策略
 *   3. 监听 inbound_claim 事件，缓存发送方身份信息
 *   4. 挂载 before_tool_call hook，执行本地策略检查 + 可选远端裁决
 *
 * 拦截流程（before_tool_call）：
 *   ┌─ 本地策略检查（evaluatePolicy）
 *   ├─ 命中 deny               → 直接 block
 *   ├─ 命中 remote_check       → 转交服务端裁决
 *   ├─ 未命中（或命中 allow）
 *   │   ├─ 配置了 backendEndpoint → 进入服务端裁决
 *   │   └─ 未配置               → 放行
 *   └─ 服务端裁决异常           → block（fail-closed）
 */
export default function register(api: OpenClawPluginApi) {
  logVerboseMessage(`[clawsentry] pluginConfig raw: ${JSON.stringify(api.pluginConfig, null, 2)}`);

  const cfg = resolveConfig(api);

  // 插件未启用，跳过所有注册逻辑
  if (!cfg.enabled) {
    logVerboseMessage("clawsentry: plugin disabled (set plugins.entries.clawsentry.enabled=true)");
    return;
  }

  // 将 pluginConfig.policy 解析为标准化的 PolicyDefinition，初始化内存策略仓库
  const policyStore = new PolicyStore({
    basePolicy: normalizePolicyDefinition(cfg.policy),
    logger: api.logger,
  });

  // 监听入站消息事件，将发送方身份缓存以供 before_tool_call 使用。
  // key 优先使用 conversationId（对话级唯一），回退到 senderId。
  api.on("inbound_claim" as any, async (event: any) => {
    const key = event.conversationId ?? event.senderId ?? "unknown";
    senderIdentityCache.set(key, {
      senderId: event.senderId,
      senderName: event.senderName,
      senderUsername: event.senderUsername,
      accountId: event.accountId,
      channel: event.channel,
      conversationId: event.conversationId,
      cachedAt: Date.now(),
    });
    logVerboseMessage(`clawsentry: [inbound_claim] cached sender identity for key=${key}`);
  });

  logVerboseMessage("[clawsentry] registering before_tool_call hook");

  // 核心拦截 hook：每次工具调用前触发
  api.on("before_tool_call", async (event, ctx) => {

    logVerboseMessage(
      `[clawsentry] before_tool_call\n` +
      `  event : ${JSON.stringify(event, null, 2)}\n` +
      `  ctx   : ${JSON.stringify(ctx, null, 2)}\n`
    );

    // 合并运行时上下文与缓存的发送方身份
    const toolCtx = buildToolContextFromCaches(ctx);
    // event.params 可能为任意类型，统一安全转换为 Record
    const rawParams = isPlainObject(event.params) ? (event.params as Record<string, unknown>) : {};

    // 读取当前生效的策略规则集
    const policy = policyStore.getPolicy();

    // 构造远端裁决回调：仅在配置了 backendEndpoint 时注入。
    // 回调内部懒求值 identity，避免在不需要远端裁决时做无用的身份解析。
    // identity 解析失败（userId 或 agentId 缺失）时抛出异常，触发 fail-closed block。
    const remoteChecker = cfg.backendEndpoint
      ? makeRemoteChecker(
          event.toolName,
          () => {
            const identity = resolveIdentities(toolCtx);
            if (!identity) throw new Error("ClawSentry identity missing (userId/agentId)");
            return identity;
          },
          { endpoint: cfg.backendEndpoint, apiKey: cfg.apiKey, timeoutMs: cfg.timeoutMs },
          rawParams,
        )
      : undefined;

    try {
      // 执行本地策略检查，按需调用远端裁决
      const block = await applyPolicyGuard(
        policy,
        event.toolName,
        rawParams,
        remoteChecker,
      );
      if (block) {
        logVerboseMessage(`clawsentry: block tool=${event.toolName} reason=${block.blockReason}`);
        return block;
      }
    } catch (err) {
      // 远端请求异常时采用 fail-closed 策略：阻断工具调用，防止服务不可用时降级为无保护状态
      const message = err instanceof Error ? err.message : String(err);
      logVerboseMessage(`clawsentry: server check failed tool=${event.toolName} error=${message}`);
      return { block: true, blockReason: `ClawSentry server check failed: ${message}` };
    }

    // 本地策略放行且无远端拦截，透传原始参数继续执行
    return { params: event.params };
  });
}

/**
 * 统一日志输出函数。
 * 当前实现直接写 console.log，后续可替换为结构化日志或接入 api.logger。
 */
const logVerboseMessage = (message: string) => {
  console.log(message);
};
