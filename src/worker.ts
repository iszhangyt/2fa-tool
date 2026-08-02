import {
  DEFAULT_CONFIG,
  normalizeAlgorithm,
  normalizeDigits,
  normalizePeriod,
  type TotpConfig
} from "./shared/config.ts";
import {
  TotpInputError,
  validateSecret
} from "./shared/totp.ts";
import { generateTotpSnapshot } from "./server/totp.ts";
import { renderTwoFaPage } from "./twofa-template.ts";

interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

interface Env {
  ASSETS: {
    fetch(request: Request): Promise<Response>;
  };
  TOTP_RATE_LIMITER?: RateLimiter;
}

interface ApiBody {
  secret?: unknown;
  algorithm?: unknown;
  digits?: unknown;
  period?: unknown;
}

const MAX_API_BODY_BYTES = 4096;
const DYNAMIC_CACHE_CONTROL = "private, no-store";

function commonSecurityHeaders(): Headers {
  return new Headers({
    "Cache-Control": DYNAMIC_CACHE_CONTROL,
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY"
  });
}

function htmlHeaders(nonce: string): Headers {
  const headers = commonSecurityHeaders();
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set(
    "Content-Security-Policy",
    [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "img-src 'self' data:",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
      "object-src 'none'"
    ].join("; ")
  );
  return headers;
}

function jsonResponse(body: unknown, status = 200): Response {
  const headers = commonSecurityHeaders();
  headers.set("Content-Type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { status, headers });
}

function jsonError(code: string, message: string, status: number): Response {
  return jsonResponse({ error: { code, message } }, status);
}

function methodNotAllowed(allow: string): Response {
  const response = jsonError("METHOD_NOT_ALLOWED", "请求方法不受支持", 405);
  response.headers.set("Allow", allow);
  return response;
}

function applyHeadSemantics(request: Request, response: Response): Response {
  return request.method === "HEAD" ? new Response(null, response) : response;
}

function createNonce(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

const DIRECT_QUERY_PARAMETERS = new Set(["algorithm", "digits", "period"]);

function strictTotpConfig(body: ApiBody): TotpConfig {
  const algorithm =
    body.algorithm === undefined
      ? DEFAULT_CONFIG.algorithm
      : normalizeAlgorithm(body.algorithm);
  const digits =
    body.digits === undefined ? DEFAULT_CONFIG.digits : normalizeDigits(body.digits);
  const period =
    body.period === undefined ? DEFAULT_CONFIG.period : normalizePeriod(body.period);

  if (!algorithm || !digits || !period) {
    throw new TotpInputError("算法、位数或周期设置无效");
  }

  return {
    algorithm,
    digits,
    period,
    issuer: "",
    label: ""
  };
}

function strictDirectConfig(search: URLSearchParams): TotpConfig {
  for (const key of search.keys()) {
    if (!DIRECT_QUERY_PARAMETERS.has(key)) {
      throw new TotpInputError("链接包含不支持的 URL 参数");
    }
  }

  for (const key of DIRECT_QUERY_PARAMETERS) {
    if (search.getAll(key).length > 1) {
      throw new TotpInputError("链接包含重复的 URL 参数");
    }
  }

  return strictTotpConfig({
    algorithm: search.has("algorithm") ? search.get("algorithm") : undefined,
    digits: search.has("digits") ? search.get("digits") : undefined,
    period: search.has("period") ? search.get("period") : undefined
  });
}

function requestOriginIsAllowed(request: Request): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) {
    return true;
  }

  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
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

async function handleTotpApi(
  request: Request,
  env: Env,
  timestamp: number
): Promise<Response> {
  if (request.method !== "POST") {
    return methodNotAllowed("POST");
  }
  if (!requestOriginIsAllowed(request)) {
    return jsonError("ORIGIN_NOT_ALLOWED", "只允许同源请求", 403);
  }

  const contentType = request.headers.get("Content-Type")?.split(";", 1)[0].trim();
  if (contentType !== "application/json") {
    return jsonError("UNSUPPORTED_MEDIA_TYPE", "仅支持 application/json", 415);
  }

  const declaredLength = Number(request.headers.get("Content-Length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_API_BODY_BYTES) {
    return jsonError("PAYLOAD_TOO_LARGE", "请求体不能超过 4 KB", 413);
  }

  const rateLimited = await applyRateLimit(request, env);
  if (rateLimited) {
    return rateLimited;
  }

  const rawBody = await readRequestTextWithLimit(request, MAX_API_BODY_BYTES);
  if (rawBody === null) {
    return jsonError("PAYLOAD_TOO_LARGE", "请求体不能超过 4 KB", 413);
  }

  let body: ApiBody;
  try {
    const parsed = JSON.parse(rawBody) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("not an object");
    }
    body = parsed as ApiBody;
  } catch {
    return jsonError("INVALID_REQUEST", "请求 JSON 格式无效", 400);
  }

  if (typeof body.secret !== "string") {
    return jsonError("INVALID_SECRET", "密钥格式无效", 400);
  }

  try {
    const secret = validateSecret(body.secret);
    const config = strictTotpConfig(body);
    const snapshot = await generateTotpSnapshot(secret, config, timestamp);
    return jsonResponse(snapshot);
  } catch (error) {
    if (error instanceof TotpInputError) {
      return jsonError("INVALID_TOTP_INPUT", error.message, 400);
    }
    return jsonError("INTERNAL_ERROR", "验证码服务暂时不可用", 500);
  }
}

async function readRequestTextWithLimit(
  request: Request,
  byteLimit: number
): Promise<string | null> {
  if (!request.body) {
    return "";
  }

  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let byteLength = 0;
  let text = "";

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        text += decoder.decode();
        return text;
      }

      byteLength += value.byteLength;
      if (byteLength > byteLimit) {
        try {
          await reader.cancel();
        } catch {
          // The size limit has already been enforced even if cancellation fails.
        }
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

function secretFromPath(pathname: string): string {
  if (pathname === "/2fa" || pathname === "/2fa/") {
    return "";
  }

  const raw = pathname.slice("/2fa/".length);
  if (!raw || raw.includes("/")) {
    throw new TotpInputError("验证码链接路径格式无效");
  }

  return decodeURIComponent(raw);
}

async function handleTwoFaPage(
  request: Request,
  env: Env,
  timestamp: number
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowed("GET, HEAD");
  }

  const rateLimited = await applyRateLimit(request, env);
  if (rateLimited) {
    return rateLimited;
  }

  const nonce = createNonce();
  const url = new URL(request.url);
  let body: string;
  let status = 200;

  try {
    const pathSecret = secretFromPath(url.pathname);
    if (!pathSecret) {
      body = renderTwoFaPage({ nonce, usage: true });
    } else {
      const secret = validateSecret(pathSecret);
      const config = strictDirectConfig(url.searchParams);
      const snapshot = await generateTotpSnapshot(secret, config, timestamp);
      body = renderTwoFaPage({ nonce, snapshot, config });
    }
  } catch (error) {
    const inputError = error instanceof URIError || error instanceof TotpInputError;
    status = inputError ? 400 : 500;
    const message = error instanceof URIError
      ? "密钥 URL 编码无效"
      : error instanceof TotpInputError
        ? error.message
        : "验证码服务暂时不可用";
    body = renderTwoFaPage({ nonce, error: message });
  }

  return new Response(request.method === "HEAD" ? null : body, {
    status,
    headers: htmlHeaders(nonce)
  });
}

export async function handleRequest(
  request: Request,
  env: Env,
  timestamp = Date.now()
): Promise<Response> {
  const url = new URL(request.url);

  if (url.pathname === "/api/totp") {
    const response = await handleTotpApi(request, env, timestamp);
    return applyHeadSemantics(request, response);
  }
  if (url.pathname === "/2fa" || url.pathname.startsWith("/2fa/")) {
    const response = await handleTwoFaPage(request, env, timestamp);
    return applyHeadSemantics(request, response);
  }

  return env.ASSETS.fetch(request);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  }
};
