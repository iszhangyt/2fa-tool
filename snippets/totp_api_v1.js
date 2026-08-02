const MAX_BODY_BYTES = 4096;
const MAX_SECRET_LENGTH = 1024;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALGORITHMS = ["SHA1", "SHA256", "SHA512"];
const DIGITS = [6, 7, 8];
const RESPONSE_HEADERS = {
  "Cache-Control": "private, no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-2FA-Engine": "snippet-v1"
};

class ApiError extends Error {
  constructor(code, message, status) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function jsonResponse(body, status = 200) {
  const headers = new Headers(RESPONSE_HEADERS);
  headers.set("Content-Type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(body), { status, headers });
}

function apiError(code, message, status) {
  return new ApiError(code, message, status);
}

function requestOriginIsAllowed(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

async function readTextWithLimit(request) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let byteLength = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      byteLength += value.byteLength;
      if (byteLength > MAX_BODY_BYTES) {
        try {
          await reader.cancel();
        } catch {}
        throw apiError("PAYLOAD_TOO_LARGE", "请求体不能超过 4 KB", 413);
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

function normalizeAlgorithm(value) {
  if (typeof value !== "string") return null;
  const normalized = value.replace("-", "").toUpperCase();
  return ALGORITHMS.includes(normalized) ? normalized : null;
}

function normalizeDigits(value) {
  const digits = Number(value);
  return DIGITS.includes(digits) ? digits : null;
}

function normalizePeriod(value) {
  const period = Number(value);
  return Number.isInteger(period) && period >= 10 && period <= 300
    ? period
    : null;
}

function strictConfig(body) {
  const algorithm = body.algorithm === undefined
    ? "SHA1"
    : normalizeAlgorithm(body.algorithm);
  const digits = body.digits === undefined ? 6 : normalizeDigits(body.digits);
  const period = body.period === undefined ? 30 : normalizePeriod(body.period);
  if (!algorithm || !digits || !period) {
    throw apiError(
      "INVALID_TOTP_INPUT",
      "算法、位数或周期设置无效",
      400
    );
  }
  return { algorithm, digits, period };
}

function validateSecret(secret) {
  const normalized = secret
    .replace(/[\s-]/g, "")
    .replace(/=+$/g, "")
    .toUpperCase();
  if (!normalized) {
    throw apiError("INVALID_TOTP_INPUT", "请输入 2FA 密钥", 400);
  }
  if (normalized.length < 8) {
    throw apiError("INVALID_TOTP_INPUT", "密钥过短，请检查后重试", 400);
  }
  if (normalized.length > MAX_SECRET_LENGTH) {
    throw apiError("INVALID_TOTP_INPUT", "密钥过长，请检查后重试", 400);
  }
  if (!/^[A-Z2-7]+$/.test(normalized)) {
    throw apiError(
      "INVALID_TOTP_INPUT",
      "密钥格式无效，仅支持 Base32 字符",
      400
    );
  }
  return normalized;
}

function decodeBase32(secret) {
  const bytes = [];
  let bits = 0;
  let value = 0;
  for (const char of secret) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }
  return new Uint8Array(bytes);
}

function counterBytes(counter) {
  const bytes = new Uint8Array(8);
  let value = BigInt(counter);
  for (let index = 7; index >= 0; index--) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
}

function arrayBuffer(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function hashName(algorithm) {
  if (algorithm === "SHA256") return "SHA-256";
  if (algorithm === "SHA512") return "SHA-512";
  return "SHA-1";
}

async function signCounter(key, counter) {
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    arrayBuffer(counterBytes(counter))
  );
  return new Uint8Array(signature);
}

function tokenFromSignature(signature, digits) {
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) * 0x1000000) +
    ((signature[offset + 1] & 0xff) << 16) +
    ((signature[offset + 2] & 0xff) << 8) +
    (signature[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

function periodData(token, counter, period) {
  const validFrom = counter * period * 1000;
  return { token, validFrom, expiresAt: validFrom + period * 1000 };
}

async function createSnapshot(secret, config, timestamp) {
  const counter = Math.floor(Math.floor(timestamp / 1000) / config.period);
  const key = await crypto.subtle.importKey(
    "raw",
    arrayBuffer(decodeBase32(secret)),
    { name: "HMAC", hash: hashName(config.algorithm) },
    false,
    ["sign"]
  );
  const [currentSignature, nextSignature] = await Promise.all([
    signCounter(key, counter),
    signCounter(key, counter + 1)
  ]);
  return {
    serverTime: timestamp,
    current: periodData(
      tokenFromSignature(currentSignature, config.digits),
      counter,
      config.period
    ),
    next: periodData(
      tokenFromSignature(nextSignature, config.digits),
      counter + 1,
      config.period
    )
  };
}

async function workerFallback(request, rawBody) {
  let fallbackRequest = request;
  if (rawBody !== undefined) {
    const headers = new Headers(request.headers);
    headers.delete("Content-Length");
    fallbackRequest = new Request(request.url, {
      method: request.method,
      headers,
      body: rawBody,
      redirect: request.redirect
    });
  }
  const response = await fetch(fallbackRequest);
  const fallbackResponse = new Response(response.body, response);
  fallbackResponse.headers.set("X-2FA-Engine", "worker-fallback");
  return fallbackResponse;
}

export default {
  async fetch(request) {
    let rawBody;
    try {
      if (request.method !== "POST") {
        return await workerFallback(request);
      }
      if (!requestOriginIsAllowed(request)) {
        throw apiError("ORIGIN_NOT_ALLOWED", "只允许同源请求", 403);
      }
      const contentType = request.headers
        .get("Content-Type")
        ?.split(";", 1)[0]
        .trim();
      if (contentType !== "application/json") {
        throw apiError(
          "UNSUPPORTED_MEDIA_TYPE",
          "仅支持 application/json",
          415
        );
      }
      const declaredLength = Number(request.headers.get("Content-Length"));
      if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
        throw apiError("PAYLOAD_TOO_LARGE", "请求体不能超过 4 KB", 413);
      }
      rawBody = await readTextWithLimit(request);
      let body;
      try {
        body = JSON.parse(rawBody);
      } catch {
        throw apiError("INVALID_REQUEST", "请求 JSON 格式无效", 400);
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw apiError("INVALID_REQUEST", "请求 JSON 格式无效", 400);
      }
      if (typeof body.secret !== "string") {
        throw apiError("INVALID_SECRET", "密钥格式无效", 400);
      }
      const secret = validateSecret(body.secret);
      const config = strictConfig(body);
      const timestamp = Date.now();
      return jsonResponse(await createSnapshot(secret, config, timestamp));
    } catch (error) {
      if (error instanceof ApiError) {
        return jsonResponse(
          { error: { code: error.code, message: error.message } },
          error.status
        );
      }
      try {
        return await workerFallback(request, rawBody);
      } catch {
        return jsonResponse(
          {
            error: {
              code: "INTERNAL_ERROR",
              message: "验证码服务暂时不可用"
            }
          },
          500
        );
      }
    }
  }
};
