import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import edgeOneDirectRoute from "../edge-functions/2fa/[[default]].ts";
import edgeOneTwoFaIndexRoute from "../edge-functions/2fa/index.ts";
import edgeOneApiRoute from "../edge-functions/api/totp.ts";
import { handleEdgeOneRequest } from "../src/edgeone.ts";

const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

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

function apiRequest(body, headers = {}) {
  return new Request("https://edgeone.example/api/totp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: "https://edgeone.example",
      ...headers
    },
    body: JSON.stringify(body)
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

test("EdgeOne API route returns the same server-computed snapshot contract", async () => {
  const response = await withFixedTime(59_000, () =>
    edgeOneApiRoute({
      request: apiRequest({
        secret: RFC_SECRET,
        algorithm: "SHA1",
        digits: 8,
        period: 30
      })
    })
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  assert.equal(body.serverTime, 59_000);
  assert.equal(body.current.token, "94287082");
  assert.equal(body.next.validFrom, 60_000);
});

test("EdgeOne API route matches all RFC 6238 hash algorithms", async () => {
  const vectors = [
    ["SHA1", "12345678901234567890", "94287082"],
    ["SHA256", "12345678901234567890123456789012", "46119246"],
    [
      "SHA512",
      "1234567890123456789012345678901234567890123456789012345678901234",
      "90693936"
    ]
  ];

  for (const [algorithm, rawSecret, expected] of vectors) {
    const response = await withFixedTime(59_000, () =>
      edgeOneApiRoute({
        request: apiRequest({
          secret: base32Encode(rawSecret),
          algorithm,
          digits: 8,
          period: 30
        })
      })
    );
    const body = await response.json();
    assert.equal(response.status, 200, algorithm);
    assert.equal(body.current.token, expected, algorithm);
  }
});

test("EdgeOne API route accepts the maximum secret and period settings", async () => {
  const response = await withFixedTime(59_000, () =>
    edgeOneApiRoute({
      request: apiRequest({
        secret: "A".repeat(1024),
        algorithm: "SHA512",
        digits: 7,
        period: 300
      })
    })
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.match(body.current.token, /^\d{7}$/);
  assert.equal(body.current.expiresAt - body.current.validFrom, 300_000);
});

test("EdgeOne direct route renders a provider-specific first HTML", async () => {
  const response = await withFixedTime(59_000, () =>
    edgeOneDirectRoute({
      request: new Request(
        `https://edgeone.example/2fa/${RFC_SECRET}?algorithm=SHA1&digits=8&period=30`
      )
    })
  );
  const html = await response.text();

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  assert.match(html, />9 4 2 8 7 0 8 2</);
  assert.match(html, /Tencent EdgeOne 边缘服务/);
  assert.doesNotMatch(html, /Cloudflare 边缘服务/);
  assert.doesNotMatch(html, new RegExp(RFC_SECRET));
});

test("EdgeOne /2fa index route keeps usage and method semantics", async () => {
  const usageResponse = await edgeOneTwoFaIndexRoute({
    request: new Request("https://edgeone.example/2fa/")
  });
  const usageHtml = await usageResponse.text();
  assert.equal(usageResponse.status, 200);
  assert.match(usageHtml, /\/2fa\/ 使用方法/);
  assert.match(usageHtml, /Tencent EdgeOne 边缘服务/);

  const methodResponse = await edgeOneTwoFaIndexRoute({
    request: new Request("https://edgeone.example/2fa", { method: "POST" })
  });
  assert.equal(methodResponse.status, 405);
  assert.equal(methodResponse.headers.get("Allow"), "GET, HEAD");
});

test("EdgeOne adapter rejects invalid direct paths and keeps HEAD bodyless", async () => {
  const invalid = await handleEdgeOneRequest(
    {
      request: new Request(`https://edgeone.example/2fa/${RFC_SECRET}/extra`)
    },
    59_000
  );
  assert.equal(invalid.status, 400);

  const head = await handleEdgeOneRequest(
    {
      request: new Request(`https://edgeone.example/2fa/${RFC_SECRET}`, {
        method: "HEAD"
      })
    },
    59_000
  );
  assert.equal(head.status, 200);
  assert.equal((await head.arrayBuffer()).byteLength, 0);
});

test("EdgeOne configuration leaves static assets asset-first and excludes MFA", () => {
  const config = JSON.parse(
    readFileSync(new URL("../edgeone.json", import.meta.url), "utf8")
  );

  assert.equal(config.buildCommand, "npm run build:edgeone");
  assert.equal(config.outputDirectory, "./dist");
  assert.equal(config.rewrites, undefined);
  assert.equal(config.headers.some((rule) => rule.source === "/*"), false);
  assert.equal(
    existsSync(new URL("../edge-functions/index.ts", import.meta.url)),
    false
  );
  assert.equal(
    existsSync(new URL("../edge-functions/mfa", import.meta.url)),
    false
  );
  assert.equal(
    existsSync(new URL("../middleware.ts", import.meta.url)),
    false
  );
});
