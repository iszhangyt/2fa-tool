import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

import edgeOneDirectRoute from "../edge-functions/2fa/[[default]].ts";
import edgeOneTwoFaIndexRoute from "../edge-functions/2fa/index.ts";
import edgeOneApiRoute from "../edge-functions/api/totp.ts";
import edgeOneMfaDirectRoute from "../edge-functions/mfa/[[default]].ts";
import edgeOneMfaIndexRoute from "../edge-functions/mfa/index.ts";
import { handleEdgeOneRequest } from "../src/edgeone.ts";
import {
  handleEdgeOneMfaRequest,
  MFA_CLIENT_SCRIPT
} from "../src/server/mfa.ts";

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

function mountMfaClient(historyState = null) {
  let monotonicTime = 0;
  let reloadCount = 0;
  const timeouts = new Map();
  const listeners = new Map();
  let intervalCallback = null;
  let nextTimer = 1;
  const elements = {
    "#app": { dataset: { server: "0", expires: "1000" } },
    "#code": {
      textContent: "94287082",
      addEventListener() {}
    },
    "#countdown": { textContent: "1" },
    "#paused": { hidden: true },
    "#toast": null
  };
  const history = {
    state: historyState,
    replaceState(value) {
      this.state = structuredClone(value);
    }
  };
  const document = {
    hidden: false,
    querySelector(selector) {
      return elements[selector] ?? null;
    },
    addEventListener(name, listener) {
      listeners.set(`document:${name}`, listener);
    }
  };
  const window = {
    addEventListener(name, listener) {
      listeners.set(`window:${name}`, listener);
    }
  };

  vm.runInNewContext(MFA_CLIENT_SCRIPT, {
    Date: { now: () => 10_000 + monotonicTime },
    Number,
    Math,
    String,
    clearTimeout(id) {
      timeouts.delete(id);
    },
    document,
    history,
    location: {
      reload() {
        reloadCount += 1;
      }
    },
    performance: {
      now: () => monotonicTime,
      getEntriesByType: () => []
    },
    setInterval(callback) {
      intervalCallback = callback;
      return 0;
    },
    setTimeout(callback) {
      const id = nextTimer++;
      timeouts.set(id, callback);
      return id;
    },
    window
  });

  return {
    get historyState() {
      return history.state;
    },
    get paused() {
      return !elements["#paused"].hidden;
    },
    get reloadCount() {
      return reloadCount;
    },
    advanceToExpiry() {
      monotonicTime = 1_001;
      const scheduled = [...timeouts.values()].at(-1);
      assert.ok(scheduled, "expiry reload should be scheduled");
      scheduled();
    },
    tickAt(time) {
      monotonicTime = time;
      assert.ok(intervalCallback, "countdown interval should be installed");
      intervalCallback();
    },
    resumeAt(time) {
      monotonicTime = time;
      const listener = listeners.get("document:visibilitychange");
      assert.ok(listener, "visibility listener should be installed");
      listener();
    }
  };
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

test("EdgeOne MFA route renders a compact provider-specific first HTML", async () => {
  const response = await withFixedTime(59_000, () =>
    edgeOneMfaDirectRoute({
      request: new Request(
        `https://edgeone.example/mfa/${RFC_SECRET}?algorithm=SHA1&digits=8&period=30`
      )
    })
  );
  const html = await response.text();

  assert.equal(response.status, 200);
  assert.equal(
    response.headers.get("Cache-Control"),
    "private, no-store, no-transform"
  );
  assert.equal(response.headers.get("X-2FA-Engine"), "mfa-edgeone-v1");
  assert.equal(response.headers.get("Referrer-Policy"), "no-referrer");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("X-Frame-Options"), "DENY");
  assert.match(response.headers.get("Content-Security-Policy"), /nonce-/);
  assert.match(html, />94287082</);
  assert.match(html, /Tencent EdgeOne Makers 边缘服务/);
  assert.match(html, /自动刷新已暂停，请刷新网页重新获取验证码。/);
  assert.doesNotMatch(html, /Cloudflare/);
  assert.doesNotMatch(html, new RegExp(RFC_SECRET));
  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /rel=["']stylesheet/i);
  assert.doesNotMatch(html, /fetch\(|XMLHttpRequest|WebSocket|crypto\.subtle/);
  assert.doesNotMatch(html, /localStorage|sessionStorage|document\.cookie/);
  assert.match(html, /history\.replaceState/);
  assert.ok(Buffer.byteLength(html) <= 8 * 1024, "MFA HTML should stay within 8 KB");
});

test("EdgeOne MFA route matches RFC 6238 algorithms and extended settings", async () => {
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
    const response = await handleEdgeOneMfaRequest(
      {
        request: new Request(
          `https://edgeone.example/mfa/${base32Encode(rawSecret)}?algorithm=${algorithm}&digits=8&period=30`
        )
      },
      59_000
    );
    assert.equal(response.status, 200, algorithm);
    assert.match(await response.text(), new RegExp(`>${expected}<`), algorithm);
  }

  const maximum = await handleEdgeOneMfaRequest(
    {
      request: new Request(
        `https://edgeone.example/mfa/${"A".repeat(1024)}?algorithm=SHA512&digits=7&period=300`
      )
    },
    59_000
  );
  assert.equal(maximum.status, 200);
  assert.match(await maximum.text(), /<strong>\d{7}<\/strong>/);

  const shortPeriod = await handleEdgeOneMfaRequest(
    {
      request: new Request(
        `https://edgeone.example/mfa/${RFC_SECRET}?digits=6&period=10`
      )
    },
    59_000
  );
  const shortPeriodHtml = await shortPeriod.text();
  assert.match(shortPeriodHtml, /<strong>\d{6}<\/strong>/);
  assert.match(shortPeriodHtml, /data-server="59000" data-expires="60000"/);
});

test("EdgeOne MFA usage, errors, methods and HEAD match the Snippet contract", async () => {
  const usage = await edgeOneMfaIndexRoute({
    request: new Request("https://edgeone.example/mfa/")
  });
  assert.equal(usage.status, 200);
  assert.match(await usage.text(), /\/mfa\/ 使用方法/);

  const cases = [
    ["/mfa/?period=30", "使用说明页面不支持 URL 参数"],
    [`/mfa/${RFC_SECRET}/extra`, "验证码链接路径格式无效"],
    [`/mfa/${RFC_SECRET}?unknown=1`, "链接包含不支持的 URL 参数"],
    [`/mfa/${RFC_SECRET}?digits=6&digits=8`, "链接包含重复的 URL 参数"],
    [`/mfa/${RFC_SECRET}?period=9`, "算法、位数或周期设置无效"],
    ["/mfa/INVALID1", "密钥格式无效，仅支持 Base32 字符"]
  ];
  for (const [path, message] of cases) {
    const response = await handleEdgeOneMfaRequest({
      request: new Request(`https://edgeone.example${path}`)
    });
    assert.equal(response.status, 400, path);
    assert.match(await response.text(), new RegExp(message), path);
  }

  const malformedEncoding = await handleEdgeOneMfaRequest({
    request: new Request("https://edgeone.example/mfa/%E0%A4%A")
  });
  assert.equal(malformedEncoding.status, 400);
  assert.match(await malformedEncoding.text(), /密钥 URL 编码无效/);

  const method = await edgeOneMfaIndexRoute({
    request: new Request("https://edgeone.example/mfa", { method: "POST" })
  });
  assert.equal(method.status, 405);
  assert.equal(method.headers.get("Allow"), "GET, HEAD");

  const head = await handleEdgeOneMfaRequest(
    {
      request: new Request(`https://edgeone.example/mfa/${RFC_SECRET}`, {
        method: "HEAD"
      })
    },
    59_000
  );
  assert.equal(head.status, 200);
  assert.equal((await head.arrayBuffer()).byteLength, 0);
});

test("EdgeOne MFA redirects unexpected computation failures to /2fa", async () => {
  const response = await handleEdgeOneMfaRequest(
    {
      request: new Request(
        `https://edgeone.example/mfa/${RFC_SECRET}?digits=8&period=30`
      )
    },
    Number.NaN
  );

  assert.equal(response.status, 307);
  assert.equal(
    response.headers.get("Location"),
    `https://edgeone.example/2fa/${RFC_SECRET}?digits=8&period=30`
  );
  assert.equal(response.headers.get("X-2FA-Engine"), "edgeone-fallback");
});

test("EdgeOne MFA performs five automatic reloads, then pauses until manual reload", () => {
  let state = null;
  let totalReloads = 0;
  let page = mountMfaClient(state);

  for (let count = 1; count <= 5; count++) {
    page.advanceToExpiry();
    totalReloads += page.reloadCount;
    assert.equal(totalReloads, count);
    state = page.historyState;
    assert.deepEqual(state, { __mfaAuto: 1, count });
    page = mountMfaClient(state);
    state = page.historyState;
    assert.deepEqual(state, { __mfaCount: count });
  }

  page.advanceToExpiry();
  assert.equal(page.reloadCount, 0, "a sixth automatic reload must not occur");
  assert.equal(page.paused, true);

  const manualReload = mountMfaClient(page.historyState);
  manualReload.advanceToExpiry();
  assert.equal(manualReload.reloadCount, 1);
  assert.deepEqual(manualReload.historyState, { __mfaAuto: 1, count: 1 });
});

test("EdgeOne MFA waits for the boundary delay instead of reloading from countdown ticks", () => {
  const page = mountMfaClient();
  page.tickAt(1_001);
  assert.equal(page.reloadCount, 0);
  page.advanceToExpiry();
  assert.equal(page.reloadCount, 1);
});

test("EdgeOne MFA only reloads on foreground recovery when the token is stale", () => {
  const current = mountMfaClient();
  current.resumeAt(500);
  assert.equal(current.reloadCount, 0);

  const stale = mountMfaClient();
  stale.resumeAt(1_001);
  assert.equal(stale.reloadCount, 1);
  assert.deepEqual(stale.historyState, { __mfaAuto: 1, count: 1 });

  const capped = mountMfaClient({ __mfaAuto: 1, count: 5 });
  capped.resumeAt(1_001);
  assert.equal(capped.reloadCount, 0);
  assert.equal(capped.paused, true);
});

test("EdgeOne configuration leaves static assets asset-first and scopes MFA routes", () => {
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
  assert.equal(existsSync(new URL("../edge-functions/mfa", import.meta.url)), true);
  assert.equal(
    existsSync(new URL("../edge-functions/mfa/index.ts", import.meta.url)),
    true
  );
  assert.equal(
    existsSync(new URL("../edge-functions/mfa/[[default]].ts", import.meta.url)),
    true
  );
  assert.equal(
    existsSync(new URL("../middleware.ts", import.meta.url)),
    false
  );
});
