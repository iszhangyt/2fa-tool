import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";

import { handleRequest } from "../src/worker.ts";
import { AUTO_REFRESH_DURATION_MS } from "../src/shared/refresh.ts";

const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

function env(rateLimitSuccess = true) {
  return {
    ASSETS: {
      fetch: async () => new Response("asset response")
    },
    TOTP_RATE_LIMITER: {
      limit: async () => ({ success: rateLimitSuccess })
    }
  };
}

function apiRequest(body, headers = {}) {
  return new Request("https://example.com/api/totp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: "https://example.com",
      ...headers
    },
    body: JSON.stringify(body)
  });
}

test("API returns current and next server-computed RFC tokens", async () => {
  const response = await handleRequest(
    apiRequest({ secret: RFC_SECRET, algorithm: "SHA1", digits: 8, period: 30 }),
    env(),
    59_000
  );
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  assert.equal(body.serverTime, 59_000);
  assert.equal(body.current.token, "94287082");
  assert.equal(body.current.expiresAt, 60_000);
  assert.equal(body.next.validFrom, 60_000);
  assert.match(body.next.token, /^\d{8}$/);
});

test("direct page contains the token in the first self-contained HTML", async () => {
  const request = new Request(
    `https://example.com/2fa/${RFC_SECRET}?algorithm=SHA1&digits=8&period=30`
  );
  const response = await handleRequest(request, env(), 59_000);
  const html = await response.text();
  const csp = response.headers.get("Content-Security-Policy");

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  assert.match(html, />9 4 2 8 7 0 8 2</);
  assert.match(html, /data-next-token="\d{8}"/);
  assert.match(
    html,
    new RegExp(`data-auto-refresh-deadline="${59_000 + AUTO_REFRESH_DURATION_MS}"`)
  );
  assert.match(html, />自动获取已停止</);
  assert.match(html, />继续获取</);
  assert.match(html, /fetch\("\/api\/totp"/);
  assert.match(html, /<link rel="icon" type="image\/svg\+xml" href="\/favicon\.svg">/);
  assert.match(html, /startTicker\(\);\s*void replenish\(\);/);
  assert.match(html, /navigation\.responseStart - navigation\.requestStart/);
  assert.match(html, /responseServerNow >= body\.next\.expiresAt/);
  assert.match(html, /recoverAfterPageFreeze/);
  assert.match(html, /document\.addEventListener\("freeze"/);
  assert.doesNotMatch(html, /if \(document\.hidden\) return/);
  assert.doesNotMatch(html, /<link[^>]+rel="stylesheet"|<script[^>]+src=/);
  assert.doesNotMatch(html, new RegExp(RFC_SECRET));
  assert.match(csp, /script-src 'nonce-[a-f0-9]+'/);

  const inlineScript = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)?.[1];
  assert.ok(inlineScript);
  assert.doesNotThrow(() => new vm.Script(inlineScript));
});

test("a frozen direct page refreshes once and starts a fresh window on resume", async () => {
  const request = new Request(
    `https://example.com/2fa/${RFC_SECRET}?algorithm=SHA1&digits=8&period=30`
  );
  const response = await handleRequest(request, env(), 59_000);
  const html = await response.text();
  const inlineScript = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)?.[1];
  assert.ok(inlineScript);

  let monotonicNow = 0;
  let fetchCount = 0;
  let tick = () => {};
  let resumeRefresh = () => {};
  const listeners = new Map();
  const classList = { add() {}, remove() {} };
  const app = {
    dataset: {
      serverTime: "59000",
      autoRefreshDeadline: "359000",
      currentToken: "94287082",
      currentValidFrom: "30000",
      currentExpiresAt: "60000",
      nextToken: "00000000",
      nextValidFrom: "60000",
      nextExpiresAt: "90000",
      algorithm: "SHA1",
      digits: "8",
      period: "30"
    }
  };
  const tokenBox = { classList, addEventListener() {} };
  const tokenValue = { textContent: "9 4 2 8 7 0 8 2" };
  const remainingValue = { textContent: "1" };
  const hint = { classList, textContent: "" };
  const pausedMessage = { hidden: true };
  const resumeButton = {
    hidden: true,
    disabled: false,
    addEventListener(type, listener) {
      if (type === "click") resumeRefresh = listener;
    }
  };
  const toast = { hidden: true, textContent: "", dataset: {} };
  const elements = new Map([
    ["#totpApp", app],
    ["#singleTokenBox", tokenBox],
    ["#singleTokenValue", tokenValue],
    ["#singleRemaining", remainingValue],
    ["#singleHint", hint],
    ["#refreshPausedMessage", pausedMessage],
    ["#resumeRefresh", resumeButton],
    ["#toast", toast]
  ]);
  const document = {
    hidden: false,
    body: { append() {} },
    querySelector(selector) {
      return elements.get(selector) ?? null;
    },
    addEventListener(type, listener) {
      listeners.set(type, listener);
    },
    createElement() {
      return {
        className: "",
        readOnly: false,
        value: "",
        remove() {},
        select() {}
      };
    },
    execCommand() {
      return true;
    }
  };
  const window = {
    addEventListener(type, listener) {
      listeners.set(type, listener);
    },
    setInterval(callback) {
      tick = callback;
      return 1;
    },
    clearInterval() {},
    setTimeout() {
      return 1;
    },
    clearTimeout() {}
  };
  const calibrationSnapshot = {
    serverTime: 59_000,
    current: { token: "94287082", validFrom: 30_000, expiresAt: 60_000 },
    next: { token: "46119246", validFrom: 60_000, expiresAt: 90_000 }
  };
  const recoverySnapshot = {
    serverTime: 600_000,
    current: { token: "12345678", validFrom: 600_000, expiresAt: 1_000_000 },
    next: { token: "87654321", validFrom: 1_000_000, expiresAt: 1_100_000 }
  };
  const context = vm.createContext({
    document,
    window,
    location: { pathname: `/2fa/${RFC_SECRET}` },
    navigator: { clipboard: { writeText: async () => {} } },
    performance: {
      now: () => monotonicNow,
      getEntriesByType: () => []
    },
    fetch: async () => {
      fetchCount += 1;
      const snapshot = fetchCount === 1 ? calibrationSnapshot : recoverySnapshot;
      return { ok: true, json: async () => snapshot };
    },
    AbortController,
    console
  });

  new vm.Script(inlineScript).runInContext(context);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(fetchCount, 1);

  monotonicNow = 250_000;
  document.hidden = true;
  listeners.get("freeze")();
  document.hidden = false;
  listeners.get("resume")();
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(fetchCount, 2);
  assert.equal(tokenValue.textContent, "1 2 3 4 5 6 7 8");
  assert.equal(pausedMessage.hidden, true);

  for (let now = 251_000; now <= 310_000; now += 1_000) {
    monotonicNow = now;
    tick();
  }
  assert.equal(pausedMessage.hidden, true);

  for (let now = 311_000; now <= 549_000; now += 1_000) {
    monotonicNow = now;
    tick();
  }
  assert.equal(pausedMessage.hidden, true);

  monotonicNow = 550_000;
  tick();
  assert.equal(pausedMessage.hidden, false);

  await resumeRefresh();
  assert.equal(fetchCount, 3);
  assert.equal(pausedMessage.hidden, true);

  for (let now = 551_000; now <= 849_000; now += 1_000) {
    monotonicNow = now;
    tick();
  }
  assert.equal(pausedMessage.hidden, true);

  monotonicNow = 850_000;
  tick();
  assert.equal(pausedMessage.hidden, false);
});

test("direct routes reject invalid parameters and extra path segments", async () => {
  const invalidUrls = [
    `https://example.com/2fa/${RFC_SECRET}?algorithm=MD5`,
    `https://example.com/2fa/${RFC_SECRET}?digits=9`,
    `https://example.com/2fa/${RFC_SECRET}?period=9`,
    `https://example.com/2fa/${RFC_SECRET}?issuer=example`,
    `https://example.com/2fa/${RFC_SECRET}?digits=6&digits=8`,
    `https://example.com/2fa/${RFC_SECRET}/extra`
  ];

  for (const url of invalidUrls) {
    const response = await handleRequest(new Request(url), env(), 59_000);
    assert.equal(response.status, 400, url);
    assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  }
});

test("HEAD responses stay bodyless on dynamic errors", async () => {
  const response = await handleRequest(
    new Request(`https://example.com/2fa/${RFC_SECRET}`, { method: "HEAD" }),
    env(false),
    59_000
  );

  assert.equal(response.status, 429);
  assert.equal((await response.arrayBuffer()).byteLength, 0);
  assert.equal(response.headers.get("Retry-After"), "60");
});

test("API rejects cross-origin and malformed requests", async () => {
  const crossOrigin = await handleRequest(
    apiRequest({ secret: RFC_SECRET }, { Origin: "https://attacker.example" }),
    env(),
    59_000
  );
  assert.equal(crossOrigin.status, 403);

  const invalidConfig = await handleRequest(
    apiRequest({ secret: RFC_SECRET, algorithm: "MD5" }),
    env(),
    59_000
  );
  assert.equal(invalidConfig.status, 400);

  const wrongType = await handleRequest(
    new Request("https://example.com/api/totp", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "{}"
    }),
    env(),
    59_000
  );
  assert.equal(wrongType.status, 415);
});

test("API rejects an oversized body even without Content-Length", async () => {
  const request = new Request("https://example.com/api/totp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: "https://example.com"
    },
    body: JSON.stringify({ secret: "A".repeat(5000) })
  });
  assert.equal(request.headers.get("Content-Length"), null);

  const response = await handleRequest(request, env(), 59_000);
  assert.equal(response.status, 413);
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
});

test("dynamic route rate limiting returns 429 without processing a secret", async () => {
  const response = await handleRequest(
    apiRequest({ secret: RFC_SECRET }),
    env(false),
    59_000
  );

  assert.equal(response.status, 429);
  assert.equal(response.headers.get("Retry-After"), "60");
});
