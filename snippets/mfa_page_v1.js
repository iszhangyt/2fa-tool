const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const MAX_SECRET_LENGTH = 1024;
const ALGORITHMS = ["SHA1", "SHA256", "SHA512"];
const DIGITS = [6, 7, 8];
const QUERY_KEYS = new Set(["algorithm", "digits", "period"]);

class InputError extends Error {}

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

function configFromSearch(search) {
  for (const key of search.keys()) {
    if (!QUERY_KEYS.has(key)) throw new InputError("链接包含不支持的 URL 参数");
  }
  for (const key of QUERY_KEYS) {
    if (search.getAll(key).length > 1) {
      throw new InputError("链接包含重复的 URL 参数");
    }
  }
  const algorithm = search.has("algorithm")
    ? normalizeAlgorithm(search.get("algorithm"))
    : "SHA1";
  const digits = search.has("digits") ? normalizeDigits(search.get("digits")) : 6;
  const period = search.has("period") ? normalizePeriod(search.get("period")) : 30;
  if (!algorithm || !digits || !period) {
    throw new InputError("算法、位数或周期设置无效");
  }
  return { algorithm, digits, period };
}

function secretFromPath(pathname) {
  if (pathname === "/mfa" || pathname === "/mfa/") return "";
  const raw = pathname.slice("/mfa/".length);
  if (!raw || raw.includes("/")) throw new InputError("验证码链接路径格式无效");
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new InputError("密钥 URL 编码无效");
  }
}

function validateSecret(secret) {
  const normalized = secret
    .replace(/[\s-]/g, "")
    .replace(/=+$/g, "")
    .toUpperCase();
  if (!normalized) throw new InputError("请输入 2FA 密钥");
  if (normalized.length < 8) throw new InputError("密钥过短，请检查后重试");
  if (normalized.length > MAX_SECRET_LENGTH) {
    throw new InputError("密钥过长，请检查后重试");
  }
  if (!/^[A-Z2-7]+$/.test(normalized)) {
    throw new InputError("密钥格式无效，仅支持 Base32 字符");
  }
  return normalized;
}

function decodeBase32(secret) {
  const bytes = [];
  let bits = 0;
  let value = 0;
  for (const char of secret) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 255);
      value &= (1 << bits) - 1;
    }
  }
  return new Uint8Array(bytes);
}

function counterBytes(counter) {
  const bytes = new Uint8Array(8);
  let value = BigInt(counter);
  for (let index = 7; index >= 0; index--) {
    bytes[index] = Number(value & 255n);
    value >>= 8n;
  }
  return bytes;
}

function bufferFrom(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function hashName(algorithm) {
  if (algorithm === "SHA256") return "SHA-256";
  if (algorithm === "SHA512") return "SHA-512";
  return "SHA-1";
}

async function snapshot(secret, config, serverTime) {
  const counter = Math.floor(Math.floor(serverTime / 1000) / config.period);
  const key = await crypto.subtle.importKey(
    "raw",
    bufferFrom(decodeBase32(secret)),
    { name: "HMAC", hash: hashName(config.algorithm) },
    false,
    ["sign"]
  );
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, bufferFrom(counterBytes(counter)))
  );
  const offset = signature[signature.length - 1] & 15;
  const binary =
    ((signature[offset] & 127) * 0x1000000) +
    ((signature[offset + 1] & 255) << 16) +
    ((signature[offset + 2] & 255) << 8) +
    (signature[offset + 3] & 255);
  const token = String(binary % 10 ** config.digits).padStart(config.digits, "0");
  const validFrom = counter * config.period * 1000;
  return {
    serverTime,
    token,
    validFrom,
    expiresAt: validFrom + config.period * 1000
  };
}

function escapeHtml(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const STYLES = `*{box-sizing:border-box}html{color:#111;background:#fff;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC",sans-serif}body{margin:0;min-width:280px}.page{min-height:100vh;padding:76px 16px;text-align:center}h1{margin:0 0 24px;font-size:26px}.code{min-width:230px;padding:20px;border:2px solid #333;border-radius:9px;background:#fff;color:#111;cursor:pointer}.code strong{display:block;min-height:49px;font:46px/1.05 ui-monospace,"SFMono-Regular",Consolas,monospace;font-variant-numeric:tabular-nums;letter-spacing:.08em}.timer{margin:24px 0 0;color:#555;font-size:18px}.timer b{display:inline-block;min-width:2ch;font-variant-numeric:tabular-nums}.tip{min-height:22px;margin:12px 0 0;color:#666}.notice{margin:24px auto 0;max-width:540px;color:#777;font-size:13px;line-height:1.6}.toast-wrap{position:fixed;top:20px;right:20px;z-index:9999;pointer-events:none}.toast{max-width:min(360px,calc(100vw - 40px));padding:13px 16px;border-radius:6px;background:#030303d9;color:#fff;box-shadow:0 3px 12px #0004;opacity:0;transform:translateX(calc(100% + 24px));transition:opacity .25s,transform .25s}.toast.show{opacity:1;transform:translateX(0)}.toast.fail{background:#9f1c16}.error{color:#b42318}.help{max-width:620px;margin:auto;text-align:left}.help h1{text-align:center}.help p{line-height:1.65;color:#555}.help code{display:block;padding:12px;border-radius:8px;background:#f5f6f8;overflow-wrap:anywhere}.help dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px}.help dt{font-weight:700}.help dd{margin:0;color:#555}@media(max-width:480px){.page{padding-top:52px}h1{font-size:23px}.code{min-width:210px}.code strong{font-size:38px}.toast-wrap{top:12px;right:12px}.toast{max-width:calc(100vw - 24px)}}`;

const SCRIPT = `(()=>{"use strict";const a=document.querySelector("#app"),c=document.querySelector("#code"),n=document.querySelector("#countdown"),z=document.querySelector("#toast");if(!a||!c||!n)return;const p=performance.now(),w=Date.now(),v=performance.getEntriesByType("navigation")[0];let s=Number(a.dataset.server);if(v&&Number.isFinite(v.requestStart)&&Number.isFinite(v.responseStart)){s+=Math.max(0,v.responseStart-v.requestStart)/2+Math.max(0,p-v.responseStart)}const e=Number(a.dataset.expires),now=()=>s+performance.now()-p;let reloading=false,timer=0,toastTimer=0;function reload(){if(reloading)return;reloading=true;location.reload()}function tick(){const left=e-now();n.textContent=String(Math.max(0,Math.ceil(left/1000)));if(left<=0)reload()}function schedule(){clearTimeout(timer);timer=setTimeout(reload,Math.max(0,e-now())+90)}function uncertain(){const drift=Date.now()-w-(performance.now()-p);return!Number.isFinite(drift)||Math.abs(drift)>500}function ensureFresh(){if(reloading)return;if(uncertain()||now()>=e){reload();return}tick();schedule()}function notify(message,ok){if(!z)return;clearTimeout(toastTimer);z.replaceChildren();const box=document.createElement("div");box.className="toast"+(ok?"":" fail");box.role="status";box.textContent=message;z.append(box);void box.offsetWidth;box.classList.add("show");toastTimer=setTimeout(()=>{box.classList.remove("show");setTimeout(()=>box.remove(),250)},2000)}async function copy(){const text=c.textContent.replace(/\\s/g,"");let ok=false;try{await navigator.clipboard.writeText(text);ok=true}catch{const x=document.createElement("textarea");x.value=text;x.readOnly=true;x.style.cssText="position:fixed;opacity:0";document.body.append(x);x.select();try{ok=document.execCommand("copy")}catch{}x.remove()}notify(ok?"已复制到剪切板":"复制失败，请手动复制",ok)}c.addEventListener("click",()=>{void copy()});document.addEventListener("visibilitychange",()=>{if(!document.hidden)ensureFresh()});window.addEventListener("pageshow",event=>{if(event.persisted)ensureFresh();else{tick();schedule()}});document.addEventListener("resume",ensureFresh);tick();schedule();setInterval(tick,250)})();`;

function validBody(data, nonce) {
  const remaining = Math.max(0, Math.ceil((data.expiresAt - data.serverTime) / 1000));
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="由 Cloudflare Snippets 边缘服务生成的 TOTP 验证码"><link rel="icon" type="image/svg+xml" href="/favicon.svg"><title>双因素认证码</title><style nonce="${nonce}">${STYLES}</style></head><body><div class="toast-wrap" id="toast" aria-live="polite" aria-atomic="true"></div><main class="page" id="app" data-server="${data.serverTime}" data-expires="${data.expiresAt}"><h1>当前验证码为</h1><button class="code" id="code" type="button" title="点击复制验证码"><strong>${data.token}</strong></button><p class="timer">倒计时 <b id="countdown">${remaining}</b>s</p><p class="tip">点击验证码可复制</p><p class="notice">验证码由 Cloudflare Snippets 边缘服务临时计算，不会持久化保存密钥。</p></main><script nonce="${nonce}">${SCRIPT}</script></body></html>`;
}

function usageBody(nonce) {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg"><title>MFA 使用方法</title><style nonce="${nonce}">${STYLES}</style></head><body><main class="page"><section class="help"><h1>/mfa/ 使用方法</h1><p>在路径后追加 Base32 密钥即可由 Cloudflare Snippets 边缘服务直接生成验证码。</p><code>/mfa/JBSWY3DPEHPK3PXP</code><p>支持的参数：</p><dl><dt>algorithm</dt><dd>SHA1、SHA256、SHA512，默认 SHA1</dd><dt>digits</dt><dd>6、7、8，默认 6</dd><dt>period</dt><dd>10 到 300 秒，默认 30</dd></dl><code>/mfa/JBSWY3DPEHPK3PXP?algorithm=SHA256&amp;digits=8&amp;period=60</code><p class="notice">密钥会出现在 URL、浏览器历史及潜在的平台请求日志中。</p></section></main></body></html>`;
}

function errorBody(message, nonce) {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" type="image/svg+xml" href="/favicon.svg"><title>验证码生成失败</title><style nonce="${nonce}">${STYLES}</style></head><body><main class="page"><h1>无法生成验证码</h1><button class="code" type="button" disabled><strong>------</strong></button><p class="tip error">${escapeHtml(message)}</p></main></body></html>`;
}

function responseHeaders(nonce) {
  return new Headers({
    "Cache-Control": "private, no-store, no-transform",
    "Content-Security-Policy": `default-src 'none';script-src 'nonce-${nonce}';style-src 'nonce-${nonce}';img-src 'self';base-uri 'none';form-action 'none';frame-ancestors 'none';object-src 'none'`,
    "Content-Type": "text/html; charset=utf-8",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Referrer-Policy": "no-referrer",
    "X-2FA-Engine": "mfa-snippet-v1",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY"
  });
}

function htmlResponse(request, body, status, nonce, extraHeaders) {
  const headers = responseHeaders(nonce);
  if (extraHeaders) {
    for (const [name, value] of Object.entries(extraHeaders)) headers.set(name, value);
  }
  return new Response(request.method === "HEAD" ? null : body, {
    status,
    headers
  });
}

function workerRedirect(request) {
  const url = new URL(request.url);
  url.pathname = url.pathname.replace(/^\/mfa(?=\/|$)/, "/2fa");
  return new Response(null, {
    status: 307,
    headers: {
      "Cache-Control": "private, no-store, no-transform",
      Location: url.toString(),
      "Referrer-Policy": "no-referrer",
      "X-2FA-Engine": "worker-fallback",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

export default {
  async fetch(request) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      const nonce = crypto.randomUUID().replaceAll("-", "");
      return htmlResponse(
        request,
        errorBody("请求方法不受支持", nonce),
        405,
        nonce,
        { Allow: "GET, HEAD" }
      );
    }
    try {
      const url = new URL(request.url);
      const nonce = crypto.randomUUID().replaceAll("-", "");
      const pathSecret = secretFromPath(url.pathname);
      if (!pathSecret) {
        if ([...url.searchParams.keys()].length) {
          throw new InputError("使用说明页面不支持 URL 参数");
        }
        return htmlResponse(request, usageBody(nonce), 200, nonce);
      }
      const secret = validateSecret(pathSecret);
      const config = configFromSearch(url.searchParams);
      const serverTime = Date.now();
      const data = await snapshot(secret, config, serverTime);
      return htmlResponse(request, validBody(data, nonce), 200, nonce);
    } catch (error) {
      if (error instanceof InputError) {
        const nonce = crypto.randomUUID().replaceAll("-", "");
        return htmlResponse(request, errorBody(error.message, nonce), 400, nonce);
      }
      return workerRedirect(request);
    }
  }
};
