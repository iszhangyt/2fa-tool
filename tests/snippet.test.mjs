import assert from "node:assert/strict";
import test from "node:test";

import snippet from "../snippets/totp_api_v1.js";
import { generateTotpSnapshot } from "../src/server/totp.ts";

function base32Encode(value) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = new TextEncoder().encode(value);
  let bits = 0;
  let buffer = 0;
  let encoded = "";

  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      encoded += alphabet[(buffer >> bits) & 31];
      buffer &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    encoded += alphabet[(buffer << (5 - bits)) & 31];
  }
  return encoded;
}

const secrets = {
  SHA1: base32Encode("12345678901234567890"),
  SHA256: base32Encode("12345678901234567890123456789012"),
  SHA512: base32Encode(
    "1234567890123456789012345678901234567890123456789012345678901234"
  )
};

function apiRequest(body, options = {}) {
  const url = options.url ?? "https://2fa.l.cd/api/totp";
  const origin = options.origin ?? new URL(url).origin;
  return new Request(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: origin,
      ...options.headers
    },
    body: typeof body === "string" ? body : JSON.stringify(body)
  });
}

async function withFixedTime(timestamp, callback) {
  const originalNow = Date.now;
  Date.now = () => timestamp;
  try {
    return await callback();
  } finally {
    Date.now = originalNow;
  }
}

test("Snippet snapshots match the Worker implementation", async () => {
  const timestamp = 1_234_567_890_000;
  const configurations = [
    { algorithm: "SHA1", digits: 6, period: 30 },
    { algorithm: "SHA256", digits: 7, period: 10 },
    { algorithm: "SHA512", digits: 8, period: 300 }
  ];

  for (const config of configurations) {
    const response = await withFixedTime(timestamp, () =>
      snippet.fetch(apiRequest({ secret: secrets[config.algorithm], ...config }))
    );
    const body = await response.json();
    const expected = await generateTotpSnapshot(
      secrets[config.algorithm],
      { ...config, issuer: "", label: "" },
      timestamp
    );

    assert.equal(response.status, 200);
    assert.equal(response.headers.get("X-2FA-Engine"), "snippet-v1");
    assert.equal(response.headers.get("Cache-Control"), "private, no-store");
    assert.deepEqual(body, expected);
  }
});

test("Snippet defaults match the Worker API defaults", async () => {
  const timestamp = 59_000;
  const response = await withFixedTime(timestamp, () =>
    snippet.fetch(apiRequest({ secret: secrets.SHA1 }))
  );
  const body = await response.json();
  const expected = await generateTotpSnapshot(
    secrets.SHA1,
    { algorithm: "SHA1", digits: 6, period: 30, issuer: "", label: "" },
    timestamp
  );

  assert.equal(response.status, 200);
  assert.deepEqual(body, expected);
});

test("Snippet validation responses retain the API contract", async () => {
  const cases = [
    [
      apiRequest({ secret: secrets.SHA1 }, { origin: "https://attacker.example" }),
      403,
      "ORIGIN_NOT_ALLOWED"
    ],
    [
      apiRequest("{}", { headers: { "Content-Type": "text/plain" } }),
      415,
      "UNSUPPORTED_MEDIA_TYPE"
    ],
    [apiRequest("not-json"), 400, "INVALID_REQUEST"],
    [apiRequest([]), 400, "INVALID_REQUEST"],
    [apiRequest({}), 400, "INVALID_SECRET"],
    [
      apiRequest({ secret: secrets.SHA1, algorithm: "MD5" }),
      400,
      "INVALID_TOTP_INPUT"
    ],
    [
      apiRequest({ secret: "A".repeat(5000) }),
      413,
      "PAYLOAD_TOO_LARGE"
    ]
  ];

  for (const [request, expectedStatus, expectedCode] of cases) {
    const response = await snippet.fetch(request);
    const body = await response.json();
    assert.equal(response.status, expectedStatus);
    assert.equal(response.headers.get("X-2FA-Engine"), "snippet-v1");
    assert.equal(body.error.code, expectedCode);
  }
});

test("Host selection is delegated to the Cloudflare Snippet rule", async () => {
  const response = await withFixedTime(59_000, () =>
    snippet.fetch(
      apiRequest(
        { secret: secrets.SHA1 },
        { url: "https://another.example/api/totp" }
      )
    )
  );

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("X-2FA-Engine"), "snippet-v1");
});

test("Unexpected errors fall back to the Worker exactly once", async () => {
  const originalNow = Date.now;
  const originalFetch = globalThis.fetch;
  let fallbackCount = 0;
  let fallbackBody;

  Date.now = () => {
    throw new Error("synthetic unexpected failure");
  };
  globalThis.fetch = async (request) => {
    fallbackCount += 1;
    fallbackBody = await request.json();
    return new Response(JSON.stringify({ source: "worker" }), {
      status: 200,
      headers: { "Content-Type": "application/json" }
    });
  };

  try {
    const response = await snippet.fetch(apiRequest({ secret: secrets.SHA1 }));
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("X-2FA-Engine"), "worker-fallback");
    assert.deepEqual(await response.json(), { source: "worker" });
    assert.equal(fallbackCount, 1);
    assert.deepEqual(fallbackBody, { secret: secrets.SHA1 });
  } finally {
    Date.now = originalNow;
    globalThis.fetch = originalFetch;
  }
});
