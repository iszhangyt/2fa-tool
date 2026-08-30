import {
  handleDynamicRequest,
  jsonError
} from "./server/dynamic.ts";
import { CLOUDFLARE_SERVICE_NAME } from "./shared/provider.ts";

interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

interface Env {
  ASSETS: {
    fetch(request: Request): Promise<Response>;
  };
  TOTP_RATE_LIMITER?: RateLimiter;
}

async function applyRateLimit(request: Request, env: Env): Promise<Response | null> {
  if (!env.TOTP_RATE_LIMITER) {
    return null;
  }

  const clientKey = request.headers.get("CF-Connecting-IP") || "unknown-client";
  const { success } = await env.TOTP_RATE_LIMITER.limit({ key: clientKey });
  if (success) {
    return null;
  }

  const response = jsonError("RATE_LIMITED", "请求过于频繁，请稍后重试", 429);
  response.headers.set("Retry-After", "60");
  return response;
}

export async function handleRequest(
  request: Request,
  env: Env,
  timestamp = Date.now()
): Promise<Response> {
  const response = await handleDynamicRequest(request, {
    serviceName: CLOUDFLARE_SERVICE_NAME,
    rateLimit: (dynamicRequest) => applyRateLimit(dynamicRequest, env),
    timestamp
  });

  return response ?? env.ASSETS.fetch(request);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  }
};
