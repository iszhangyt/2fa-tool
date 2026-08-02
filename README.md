# 2FA 验证工具

一个部署在 Cloudflare Workers 上的在线 TOTP/2FA 验证码工具。验证码由 Worker 使用边缘节点时间临时计算，不依赖浏览器 Web Crypto 或用户电脑时间。

## 功能

- Worker 服务端生成当前和下一周期 TOTP，支持 SHA1、SHA256、SHA512
- 支持 6、7、8 位验证码和 10 到 300 秒周期
- `/2fa/YOUR_SECRET` 首个 HTML 直接包含验证码，无需等待前端计算
- 周期切换只更新验证码和倒计时，不刷新页面
- 自动获取可在前台和后台标签页中运行，达到内部上限后提示手动继续
- 每次点击“继续获取”都会开始一个新的自动获取周期
- 支持生成验证器二维码
- 支持在浏览器本地保存密钥和账号名
- 独立页支持 GET 参数：`algorithm`、`digits`、`period`

独立页会严格校验路径和参数；不支持的参数、重复参数、非法取值或多余路径段会返回 `400`。

## 本地开发与测试

```bash
npm ci
npm test
npm run dev
```

`npm run dev` 用于开发首页静态界面。要同时调试 Worker API 和 `/2fa/*` 动态页面，使用：

```bash
npm run preview
```

测试覆盖 RFC 6238 的 SHA1、SHA256、SHA512 官方向量，以及 API、请求体限制、服务端首屏、首次时间校准、后台恢复、安全头、跨域限制和限流响应。

## 构建与部署

```bash
npm run build
npm run deploy
```

通过 Cloudflare Workers Builds 自动部署时：

- Build command：`npm run build`
- Deploy command：`npx wrangler deploy`
- Production branch：`main`

不要把 Dashboard 的 Deploy command 改成 `npm run deploy`，否则会在 Cloudflare 已完成 Build command 后重复构建。

`wrangler.jsonc` 已配置：

- Static Assets 使用 asset-first，只有 `/api/*`、`/2fa`、`/2fa/*` 优先运行 Worker
- 首页允许浏览器缓存 1 小时并支持 1 天 `stale-while-revalidate`
- 带 hash 的 `/assets/*` 使用一年 `immutable` 缓存
- 动态验证码 HTML 和 API 响应使用 `private, no-store`
- TOTP 动态路由共享每个客户端每分钟 120 次的 Rate Limiting binding
- Workers observability 关闭，应用代码也不会记录密钥或验证码

建议在 Cloudflare Dashboard 确认 Brotli、HTTP/2 和 HTTP/3 已启用。

浏览器可能因省电、内存回收或系统休眠而彻底冻结后台标签页，这是网页无法绕过的平台行为。本工具不会因 `document.hidden` 主动停止获取；在浏览器仍允许计时器运行时会继续后台更新。页面从冻结状态恢复后，会立即向服务端获取一次最新状态，并重新开始自动获取周期；普通的前后台切换不会重置周期。

相关文档：

- https://developers.cloudflare.com/workers/static-assets/routing/worker-script/
- https://developers.cloudflare.com/workers/runtime-apis/web-crypto/
- https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/
- https://developers.cloudflare.com/workers/ci-cd/builds/git-integration/

## API

同源页面通过 `POST /api/totp` 请求验证码：

```json
{
  "secret": "JBSWY3DPEHPK3PXP",
  "algorithm": "SHA1",
  "digits": 6,
  "period": 30
}
```

响应同时提供当前和下一周期，使浏览器能在周期边界立即切换：

```json
{
  "serverTime": 1785640000000,
  "current": {
    "token": "123456",
    "validFrom": 1785639990000,
    "expiresAt": 1785640020000
  },
  "next": {
    "token": "654321",
    "validFrom": 1785640020000,
    "expiresAt": 1785640050000
  }
}
```

## URL 示例

```text
/2fa/JBSWY3DPEHPK3PXP
/2fa/JBSWY3DPEHPK3PXP?algorithm=SHA256&digits=8&period=60
```

## 安全说明

- Worker 只在单次请求内存中使用密钥，不写入 KV、D1 或其他持久化存储
- API 请求体、密钥和验证码不会由应用代码记录
- `/2fa/YOUR_SECRET` 会让密钥出现在 URL、浏览器历史及潜在的平台级请求日志中
- 首页保存的密钥仅写入当前浏览器的 `localStorage`，但生成验证码时会发送到 Worker
- 所有动态响应均禁止缓存并使用严格 CSP、`no-referrer`、`nosniff` 和防 iframe 响应头
- 请只通过 HTTPS 使用，并妥善保管真实 2FA 密钥
