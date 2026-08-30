import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import { AUTO_REFRESH_DURATION_MS } from "../src/shared/refresh.ts";

const mainSource = readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
const indexSource = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const sharedTotpSource = readFileSync(
  new URL("../src/shared/totp.ts", import.meta.url),
  "utf8"
);
const serverTotpSource = readFileSync(
  new URL("../src/server/totp.ts", import.meta.url),
  "utf8"
);
const templateSource = readFileSync(
  new URL("../src/twofa-template.ts", import.meta.url),
  "utf8"
);
const staticHeadersSource = readFileSync(
  new URL("../public/_headers", import.meta.url),
  "utf8"
);
const providerSource = readFileSync(
  new URL("../src/shared/provider.ts", import.meta.url),
  "utf8"
);
const edgeOneConfigSource = readFileSync(
  new URL("../edgeone.json", import.meta.url),
  "utf8"
);

test("browser-reachable TOTP module contains no local HMAC implementation", () => {
  assert.doesNotMatch(sharedTotpSource, /crypto\.subtle|BigInt|generateToken/);
  assert.doesNotMatch(
    mainSource,
    /generateToken|timeCounter\s*\(|remainingSeconds\s*\(/
  );
  assert.match(serverTotpSource, /crypto\.subtle\.importKey/);
  assert.match(serverTotpSource, /BigInt/);
});

test("legacy browser-computed standalone page files are removed", () => {
  assert.equal(
    existsSync(new URL("../src/twofa-page.ts", import.meta.url)),
    false
  );
  assert.equal(
    existsSync(new URL("../2fa/index.html", import.meta.url)),
    false
  );
});

test("auto refresh has a fixed cap and is not disabled for hidden pages", () => {
  assert.equal(AUTO_REFRESH_DURATION_MS, 300_000);
  assert.doesNotMatch(
    mainSource,
    /document\.hidden\s*\|\|\s*retryTimer|!activeCurrent\s*\|\|\s*document\.hidden/
  );
  assert.doesNotMatch(templateSource, /if \(document\.hidden\) return/);
  assert.match(mainSource, /pauseAutoRefreshSession/);
  assert.match(templateSource, /pauseAutoRefresh/);
  assert.match(mainSource, /resumeRefreshButton\.addEventListener/);
  assert.match(templateSource, /resumeButton\.addEventListener/);
  assert.match(mainSource, /recoverAfterPageFreeze/);
  assert.match(templateSource, /recoverAfterPageFreeze/);
  assert.match(mainSource, /document\.addEventListener\("freeze"/);
  assert.match(templateSource, /document\.addEventListener\("freeze"/);
  assert.match(
    mainSource,
    /requestAndApplySnapshot\(secret, config, true, true\)/
  );
  assert.match(templateSource, /await replenish\(true\)/);
  assert.match(mainSource, /responseServerNow >= result\.snapshot\.next\.expiresAt/);
  assert.match(templateSource, /responseServerNow >= body\.next\.expiresAt/);
});

test("QR module failures are retryable and handled in the page", () => {
  assert.match(mainSource, /qrCodeModulePromise = null/);
  assert.match(mainSource, /二维码生成失败，请检查网络后重试/);
  assert.match(mainSource, /async function drawQrCode[^]*Promise<boolean>/);
});

test("static pages receive the baseline security headers", () => {
  for (const source of [staticHeadersSource, edgeOneConfigSource]) {
    assert.match(source, /Content-Security-Policy/);
    assert.match(source, /Referrer-Policy/);
    assert.match(source, /X-Content-Type-Options/);
    assert.match(source, /X-Frame-Options/);
  }
});

test("user-facing copy selects the deployment platform service name", () => {
  assert.match(indexSource, /__EDGE_SERVICE_NAME__/);
  assert.match(mainSource, /browserServiceName\(import\.meta\.env\.MODE\)/);
  assert.match(templateSource, /serviceName/);
  assert.match(providerSource, /Cloudflare 边缘服务/);
  assert.match(providerSource, /Tencent EdgeOne 边缘服务/);
  assert.doesNotMatch(providerSource, /Cloudflare Worker/);
});
