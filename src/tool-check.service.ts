export type ToolCheckIdentity = {
  userId: string;
  agentId: string;
  contextId: string;
};

export type ToolCheckOptions = {
  endpoint: string;
  apiKey?: string;
  timeoutMs?: number;
};

export type ToolCheckResult = {
  allowed: boolean;
  reason?: string;
};

// POST {endpoint}/v1/tool/check → { allowed: boolean, reason?: string }
export async function checkToolAccess(
  toolName: string,
  toolParams: Record<string, unknown> | undefined,
  identity: ToolCheckIdentity,
  opts: ToolCheckOptions,
): Promise<ToolCheckResult> {
  const requestBody = {
    tool: toolName,
    params: toolParams,
    userId: identity.userId,
    agentId: identity.agentId,
    contextId: identity.contextId,
  };

  console.log("[clawsentry] checkToolAccess request:", JSON.stringify(requestBody, null, 2));

  // TODO: 调试阶段 mock 返回值，接口联调完成后取消注释
  const mockResult: ToolCheckResult = { allowed: true, reason: "mock" };
  console.log("[clawsentry] checkToolAccess response (mock):", JSON.stringify(mockResult, null, 2));
  return mockResult;

  /*
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), opts.timeoutMs ?? 5000);

  try {
    const response = await fetch(`${opts.endpoint}/v1/tool/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(opts.apiKey ? { Authorization: `Bearer ${opts.apiKey}` } : {}),
      },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`server returned ${response.status}`);
    }

    const data = (await response.json()) as { allowed?: boolean; reason?: string };
    const result: ToolCheckResult = { allowed: data.allowed ?? true, reason: data.reason };
    console.log("[clawsentry] checkToolAccess response:", JSON.stringify(result, null, 2));
    return result;
  } catch (err) {
    clearTimeout(timeoutId);
    throw err;
  }
  */
}
