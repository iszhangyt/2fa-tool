import type { TotpConfig } from "./shared/config.ts";
import { AUTO_REFRESH_DURATION_MS } from "./shared/refresh.ts";
import type { TotpSnapshot } from "./shared/totp.ts";

interface TwoFaPageOptions {
  nonce: string;
  serviceName: string;
  snapshot?: TotpSnapshot;
  config?: TotpConfig;
  error?: string;
  usage?: boolean;
}

const SHIELD_ICON = `
  <svg viewBox="0 0 1024 1024" role="img" aria-label="2FA">
    <path d="M168 83.2 438.4 8c46.4-11.2 97.6-11.2 148.8 0l270.4 75.2c51.2 11.2 86.4 57.6 86.4 108.8v315.2c0 206.4-126.4 395.2-321.6 470.4L512 1024l-108.8-46.4C208 904 81.6 713.6 81.6 507.2V192c0-51.2 35.2-97.6 86.4-108.8zm344 854.4 80-33.6c161.6-62.4 270.4-220.8 270.4-395.2V192c0-12.8-8-27.2-24-30.4L568 86.4C547.2 81.6 528 80 510.4 80s-35.2 1.6-52.8 6.4L188.8 160c-17.6 3.2-27.2 17.6-27.2 32v315.2c0 174.4 108.8 334.4 270.4 395.2z" fill="#08f"/>
    <path d="M664 531.2c16-16 43.2-16 59.2 0s16 43.2 0 59.2l-136 136c-16 16-43.2 16-59.2 0s-16-43.2 0-59.2zm-54.4-174.4c16-16 43.2-16 59.2 0s16 43.2 0 59.2L419.2 667.2c-16 16-43.2 16-59.2 0s-16-43.2 0-59.2zm-174.4-60.8c16-16 43.2-16 59.2 0s16 43.2 0 59.2l-136 131.2c-16 16-43.2 16-59.2 0s-16-43.2 0-59.2z" fill="#8bd5ff"/>
  </svg>`;

const PAGE_STYLES = `
  :root{color:#071b38;background:#eef3f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;font-synthesis:none;text-rendering:optimizeLegibility}
  *{box-sizing:border-box}body{min-width:320px;min-height:100vh;margin:0;background:#eef3f9}button{font:inherit;cursor:pointer}.shell{display:grid;min-height:100vh;place-items:center;padding:34px 18px}.card{width:min(470px,100%);padding:38px 42px;border:1px solid #dce5ef;border-radius:18px;background:#fff;text-align:center;box-shadow:0 20px 50px rgba(25,40,62,.08)}
  .icon{width:60px;height:60px;margin:0 auto 22px}.icon svg{display:block;width:100%;height:100%}.card h1{margin:0 0 22px;color:#061a35;font-size:22px;font-weight:800}.token-box{display:block;width:100%;min-height:132px;padding:22px 18px 18px;border:1px solid #ace0ff;border-radius:16px;background:#eef9ff;color:#1f42b3;text-align:center;transition:border-color .15s ease,box-shadow .15s ease,transform .15s ease}.token-box:hover,.token-box:focus-visible{border-color:#7ccfff;box-shadow:0 10px 26px rgba(30,136,229,.12);transform:translateY(-2px)}.token-box:focus-visible{outline:3px solid rgba(30,136,229,.22);outline-offset:4px}.token-box span{display:block;margin-bottom:18px;color:#075ea7;font-size:14px;font-weight:800}.token-box strong{display:block;min-height:47px;font-family:"SF Mono",Monaco,"Courier New",monospace;font-size:42px;line-height:1.1;font-weight:800;font-variant-numeric:tabular-nums;white-space:nowrap}.token-box.invalid{border-color:#ffb7b7;background:#fff6f6;color:#d72f2f;cursor:default}.timer{margin-top:16px;padding:18px 22px;border:1px solid #ffd35a;border-radius:16px;background:#fff9e8}.timer p{margin:0;color:#8a330c;font-size:16px;font-weight:800}.timer strong{display:inline-block;min-width:2ch;font-family:"SF Mono",Monaco,"Courier New",monospace;font-size:22px;font-variant-numeric:tabular-nums}.hint{min-height:20px;margin:18px 0 0;color:#94a3b8;font-size:14px;font-weight:800}.hint.error{color:#d72f2f}.paused-message{margin:14px 0 0;color:#8a330c;font-size:14px;font-weight:700}.resume-refresh{min-height:40px;margin:12px auto 0;padding:0 18px;border:0;border-radius:10px;background:#f59e0b;color:#fff;font-weight:800}.resume-refresh:disabled{cursor:wait;opacity:.65}.help{margin-top:6px;text-align:left}.help h2{margin:0 0 14px;color:#061a35;font-size:18px}.help p{margin:14px 0 10px;color:#53677f;line-height:1.6}.help code{display:block;overflow-wrap:anywhere;padding:12px 14px;border:1px solid #d8e7f4;border-radius:10px;background:#f8fbff;color:#075ea7;font-family:"SF Mono",Monaco,"Courier New",monospace;font-size:13px}.help dl{display:grid;gap:8px;margin:0 0 14px}.help dl div{display:grid;grid-template-columns:88px 1fr;gap:12px}.help dt{color:#0a1d3b;font-family:"SF Mono",Monaco,"Courier New",monospace;font-weight:800}.help dd{margin:0;color:#60738d}.notice{margin:18px 0 0;color:#60738d;font-size:13px;line-height:1.6}.toast{position:fixed;left:50%;bottom:24px;z-index:20;min-width:150px;max-width:min(360px,calc(100% - 32px));padding:10px 14px;border-radius:12px;background:#0f172a;color:#fff;text-align:center;box-shadow:0 10px 24px rgba(15,23,42,.2);transform:translateX(-50%)}.copy-helper{position:fixed;opacity:0}[hidden]{display:none!important}
  @media(max-width:640px){.shell{padding:24px 14px}.card{padding:32px 22px}.token-box{min-height:126px}.token-box strong{font-size:clamp(24px,8vw,36px)}.help dl div{grid-template-columns:1fr;gap:4px}}
`;

const CLIENT_SCRIPT = `
  (() => {
    "use strict";
    const app = document.querySelector("#totpApp");
    if (!app || !app.dataset.currentToken) return;

    const tokenBox = document.querySelector("#singleTokenBox");
    const tokenValue = document.querySelector("#singleTokenValue");
    const remainingValue = document.querySelector("#singleRemaining");
    const hint = document.querySelector("#singleHint");
    const pausedMessage = document.querySelector("#refreshPausedMessage");
    const resumeButton = document.querySelector("#resumeRefresh");
    const toast = document.querySelector("#toast");
    const retryDelays = [1000, 2000, 4000, 10000];
    const autoRefreshDuration = ${AUTO_REFRESH_DURATION_MS};
    const requestConfig = {
      algorithm: app.dataset.algorithm,
      digits: Number(app.dataset.digits),
      period: Number(app.dataset.period)
    };

    let current = readPeriod("current");
    let next = readPeriod("next");
    let anchorMono = performance.now();
    const navigation = performance.getEntriesByType("navigation")[0];
    const initialHalfRoundTrip = navigation &&
      Number.isFinite(navigation.requestStart) &&
      Number.isFinite(navigation.responseStart)
      ? Math.max(0, navigation.responseStart - navigation.requestStart) / 2
      : 0;
    const parsedAfterResponse = navigation && Number.isFinite(navigation.responseStart)
      ? Math.max(0, anchorMono - navigation.responseStart)
      : 0;
    let anchorServerTime = Number(app.dataset.serverTime) +
      initialHalfRoundTrip + parsedAfterResponse;
    let activeToken = current.token;
    let requestInFlight = null;
    let requestController = null;
    let ticker = 0;
    let retryTimer = 0;
    let retryIndex = 0;
    let expiredShown = false;
    let autoRefreshActive = true;
    let autoRefreshDeadline = Number(app.dataset.autoRefreshDeadline);
    let pageRecoveryRequired = false;
    let pageRecoveryInFlight = false;
    let lastLifecycleHeartbeat = performance.now();
    const suspensionGap = 5000;

    function readPeriod(prefix) {
      return {
        token: app.dataset[prefix + "Token"] || "",
        validFrom: Number(app.dataset[prefix + "ValidFrom"]),
        expiresAt: Number(app.dataset[prefix + "ExpiresAt"])
      };
    }

    function formatToken(token) {
      return token.split("").join(" ");
    }

    function estimatedServerNow() {
      return anchorServerTime + (performance.now() - anchorMono);
    }

    function startTicker() {
      if (!ticker) ticker = window.setInterval(tick, 250);
    }

    function stopTicker() {
      if (ticker) window.clearInterval(ticker);
      ticker = 0;
    }

    function setPausedControls(paused) {
      pausedMessage.hidden = !paused;
      resumeButton.hidden = !paused;
      resumeButton.disabled = false;
    }

    function pauseAutoRefresh() {
      if (!autoRefreshActive) return;
      autoRefreshActive = false;
      autoRefreshDeadline = 0;
      if (retryTimer) window.clearTimeout(retryTimer);
      retryTimer = 0;
      retryIndex = 0;
      if (requestController) requestController.abort();
      setPausedControls(true);
      hint.classList.remove("error");
      hint.textContent = "点击验证码可复制";
    }

    function showToken(period) {
      current = period;
      activeToken = period.token;
      const formatted = formatToken(period.token);
      if (tokenValue.textContent !== formatted) tokenValue.textContent = formatted;
      tokenBox.classList.remove("invalid");
      hint.classList.remove("error");
      hint.textContent = "点击验证码可复制";
      expiredShown = false;
    }

    function showExpired() {
      if (expiredShown) return;
      expiredShown = true;
      activeToken = "";
      tokenValue.textContent = "------";
      tokenBox.classList.add("invalid");
      hint.classList.add("error");
      hint.textContent = "连接失败，正在重试";
    }

    function adoptSnapshot(snapshot, requestEnded, halfRoundTrip, startNewSession) {
      anchorMono = requestEnded;
      anchorServerTime = snapshot.serverTime + halfRoundTrip;
      current = snapshot.current;
      next = snapshot.next;
      if (startNewSession) {
        autoRefreshActive = true;
        autoRefreshDeadline = estimatedServerNow() + autoRefreshDuration;
        pageRecoveryRequired = false;
        lastLifecycleHeartbeat = performance.now();
        setPausedControls(false);
      }
      const now = estimatedServerNow();
      if (now >= current.expiresAt && now < next.expiresAt) {
        current = next;
        next = null;
      }
      showToken(current);
      startTicker();
      retryIndex = 0;
      if (retryTimer) window.clearTimeout(retryTimer);
      retryTimer = 0;
    }

    function getSecret() {
      const raw = location.pathname.replace(/^\\/2fa\\/?/, "").split("/")[0] || "";
      return decodeURIComponent(raw);
    }

    function isPeriod(value) {
      return value && typeof value.token === "string" &&
        Number.isFinite(value.validFrom) && Number.isFinite(value.expiresAt);
    }

    function isSnapshot(value) {
      return value && Number.isFinite(value.serverTime) &&
        isPeriod(value.current) && isPeriod(value.next);
    }

    async function replenish(startNewSession = false) {
      if (requestInFlight || (!autoRefreshActive && !startNewSession)) {
        return requestInFlight || false;
      }
      const started = performance.now();
      const controller = new AbortController();
      requestController = controller;
      requestInFlight = fetch("/api/totp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        credentials: "same-origin",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
        body: JSON.stringify({ secret: getSecret(), ...requestConfig })
      }).then(async (response) => {
        const body = await response.json().catch(() => null);
        if (!response.ok || !isSnapshot(body)) {
          throw new Error(body && body.error && body.error.message || "刷新失败");
        }
        const ended = performance.now();
        if (!autoRefreshActive && !startNewSession) return false;
        const halfRoundTrip = Math.max(0, ended - started) / 2;
        const responseServerNow = body.serverTime + halfRoundTrip;
        if (
          !startNewSession &&
          autoRefreshActive &&
          responseServerNow >= autoRefreshDeadline
        ) {
          anchorMono = ended;
          anchorServerTime = responseServerNow;
          pauseAutoRefresh();
          tick();
          return false;
        }
        if (responseServerNow >= body.next.expiresAt) {
          throw new Error("验证码响应已过期");
        }
        adoptSnapshot(
          body,
          ended,
          halfRoundTrip,
          startNewSession
        );
        return true;
      }).catch(() => {
        if (startNewSession) {
          autoRefreshActive = false;
          setPausedControls(true);
          hint.classList.add("error");
          hint.textContent = "获取失败，请检查网络后重试";
        } else {
          scheduleRetry();
        }
        return false;
      }).finally(() => {
        requestInFlight = null;
        if (requestController === controller) requestController = null;
        resumeButton.disabled = false;
      });
      return requestInFlight;
    }

    function scheduleRetry() {
      if (!autoRefreshActive || pageRecoveryInFlight || retryTimer) return;
      const delay = retryDelays[Math.min(retryIndex, retryDelays.length - 1)];
      retryIndex += 1;
      retryTimer = window.setTimeout(() => {
        retryTimer = 0;
        void replenish();
      }, delay);
    }

    function tick() {
      const heartbeat = performance.now();
      if (heartbeat - lastLifecycleHeartbeat >= suspensionGap) {
        pageRecoveryRequired = true;
      }
      lastLifecycleHeartbeat = heartbeat;
      if (!document.hidden && pageRecoveryRequired) {
        void recoverAfterPageFreeze();
        return;
      }
      if (pageRecoveryInFlight) return;

      const now = estimatedServerNow();
      if (autoRefreshActive && now >= autoRefreshDeadline) {
        pauseAutoRefresh();
      }
      if (now >= current.expiresAt) {
        if (autoRefreshActive && next && now < next.expiresAt) {
          const prepared = next;
          next = null;
          showToken(prepared);
          void replenish();
        } else if (autoRefreshActive) {
          showExpired();
          void replenish();
        } else {
          activeToken = "";
          tokenValue.textContent = "------";
          tokenBox.classList.add("invalid");
          hint.classList.remove("error");
          hint.textContent = "当前验证码已过期，点击下方按钮继续获取";
          stopTicker();
        }
      }
      const remaining = Math.max(0, Math.ceil((current.expiresAt - now) / 1000));
      remainingValue.textContent = String(remaining);
    }

    async function recoverAfterPageFreeze() {
      if (pageRecoveryInFlight) return;
      pageRecoveryRequired = false;
      pageRecoveryInFlight = true;
      try {
        if (requestController) requestController.abort();
        if (requestInFlight) await requestInFlight;
        await replenish(true);
      } finally {
        pageRecoveryInFlight = false;
        lastLifecycleHeartbeat = performance.now();
      }
    }

    async function copyToken() {
      if (!activeToken) return;
      let copied = false;
      try {
        await navigator.clipboard.writeText(activeToken);
        copied = true;
      } catch {
        const textarea = document.createElement("textarea");
        textarea.value = activeToken;
        textarea.readOnly = true;
        textarea.className = "copy-helper";
        document.body.append(textarea);
        textarea.select();
        copied = document.execCommand("copy");
        textarea.remove();
      }
      toast.textContent = copied ? "验证码已复制" : "复制失败，请手动复制";
      toast.hidden = false;
      window.clearTimeout(Number(toast.dataset.timer || 0));
      toast.dataset.timer = String(window.setTimeout(() => { toast.hidden = true; }, 1800));
    }

    tokenBox.addEventListener("click", () => { void copyToken(); });
    resumeButton.addEventListener("click", async () => {
      resumeButton.disabled = true;
      if (requestInFlight) await requestInFlight;
      const refreshed = autoRefreshActive ? true : await replenish(true);
      if (!refreshed) setPausedControls(true);
    });
    document.addEventListener("visibilitychange", () => {
      tick();
      if (!document.hidden) {
        if (pageRecoveryRequired) {
          void recoverAfterPageFreeze();
        } else if (!pageRecoveryInFlight && autoRefreshActive) {
          void replenish();
        }
      }
    });
    document.addEventListener("freeze", () => {
      pageRecoveryRequired = true;
    });
    document.addEventListener("resume", () => {
      if (!document.hidden) void recoverAfterPageFreeze();
    });
    window.addEventListener("pageshow", (event) => {
      if (event.persisted) {
        pageRecoveryRequired = true;
        void recoverAfterPageFreeze();
      }
    });
    tick();
    startTicker();
    void replenish();
  })();
`;

function formatToken(token: string): string {
  return token.split("").join(" ");
}

function validContent(
  snapshot: TotpSnapshot,
  config: TotpConfig,
  serviceName: string
): string {
  return `
    <main
      class="shell"
      id="totpApp"
      data-server-time="${snapshot.serverTime}"
      data-auto-refresh-deadline="${snapshot.serverTime + AUTO_REFRESH_DURATION_MS}"
      data-current-token="${snapshot.current.token}"
      data-current-valid-from="${snapshot.current.validFrom}"
      data-current-expires-at="${snapshot.current.expiresAt}"
      data-next-token="${snapshot.next.token}"
      data-next-valid-from="${snapshot.next.validFrom}"
      data-next-expires-at="${snapshot.next.expiresAt}"
      data-algorithm="${config.algorithm}"
      data-digits="${config.digits}"
      data-period="${config.period}"
    >
      <section class="card" aria-label="双因素认证码">
        <div class="icon">${SHIELD_ICON}</div>
        <h1>双因素认证码</h1>
        <button class="token-box" id="singleTokenBox" type="button" aria-label="复制当前验证码">
          <span>当前验证码</span>
          <strong id="singleTokenValue">${formatToken(snapshot.current.token)}</strong>
        </button>
        <section class="timer" aria-label="验证码剩余时间">
          <p>倒计时 <strong id="singleRemaining">${Math.max(0, Math.ceil((snapshot.current.expiresAt - snapshot.serverTime) / 1000))}</strong> 秒</p>
        </section>
        <p class="hint" id="singleHint" aria-live="polite">点击验证码可复制</p>
        <p class="paused-message" id="refreshPausedMessage" role="status" hidden>自动获取已停止</p>
        <button class="resume-refresh" id="resumeRefresh" type="button" hidden>继续获取</button>
        <p class="notice">验证码由 ${escapeHtml(serviceName)}临时计算，不会持久化保存密钥。</p>
      </section>
    </main>
    <div class="toast" id="toast" role="status" hidden></div>`;
}

function errorContent(message: string): string {
  return `
    <main class="shell">
      <section class="card" aria-label="验证码生成失败">
        <div class="icon">${SHIELD_ICON}</div>
        <h1>双因素认证码</h1>
        <button class="token-box invalid" type="button" disabled>
          <span>无法生成验证码</span>
          <strong>------</strong>
        </button>
        <p class="hint error">${escapeHtml(message)}</p>
      </section>
    </main>`;
}

function usageContent(serviceName: string): string {
  return `
    <main class="shell">
      <section class="card" aria-label="2FA 使用方法">
        <div class="icon">${SHIELD_ICON}</div>
        <div class="help">
          <h2>/2fa/ 使用方法</h2>
          <p>在路径后追加 Base32 密钥即可由服务器直接生成验证码。</p>
          <code>/2fa/JBSWY3DPEHPK3PXP</code>
          <p>支持的 GET 参数：</p>
          <dl>
            <div><dt>algorithm</dt><dd>SHA1、SHA256、SHA512，默认 SHA1</dd></div>
            <div><dt>digits</dt><dd>6、7、8，默认 6</dd></div>
            <div><dt>period</dt><dd>10 到 300 秒，默认 30</dd></div>
          </dl>
          <code>/2fa/JBSWY3DPEHPK3PXP?algorithm=SHA256&amp;digits=8&amp;period=60</code>
          <p class="notice">密钥会发送到 ${escapeHtml(serviceName)}临时计算，并可能出现在 URL 历史或平台请求日志中。</p>
        </div>
      </section>
    </main>`;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function renderTwoFaPage(options: TwoFaPageOptions): string {
  const { nonce, serviceName, snapshot, config, error, usage } = options;
  const escapedServiceName = escapeHtml(serviceName);
  const content = usage
    ? usageContent(serviceName)
    : snapshot && config
      ? validContent(snapshot, config, serviceName)
      : errorContent(error ?? "生成失败，请检查链接");
  const script = snapshot && config
    ? `<script nonce="${nonce}">${CLIENT_SCRIPT}</script>`
    : "";

  return `<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="description" content="由 ${escapedServiceName}生成的 TOTP 验证码">
    <link rel="icon" type="image/svg+xml" href="/favicon.svg">
    <title>双因素认证码</title>
    <style nonce="${nonce}">${PAGE_STYLES}</style>
  </head>
  <body>
    ${content}
    ${script}
  </body>
</html>`;
}
