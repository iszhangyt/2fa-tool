# 2FA 验证工具

一个支持同时部署到 Cloudflare Workers 和 Tencent EdgeOne Makers 的在线 TOTP/2FA 验证码工具。独立页和 `POST /api/totp` 都由部署平台的边缘服务计算，不依赖浏览器 Web Crypto 或用户电脑时间；Cloudflare 可使用独立 Snippet 接管 API 和极简 `/mfa/*` 页面，EdgeOne 则通过原生 Edge Function 提供对应的 `/mfa/*` 页面。

## 功能

- Cloudflare Worker、Cloudflare Snippet 和 EdgeOne Edge Function 服务端生成当前和下一周期 TOTP，支持 SHA1、SHA256、SHA512
- 支持 6、7、8 位验证码和 10 到 300 秒周期
- `/2fa/YOUR_SECRET` 首个 HTML 直接包含验证码，无需等待前端计算
- `/mfa/YOUR_SECRET` 提供 CSS、JavaScript 全内联的极简服务端直出页面，不调用 `/api/totp`
- 首页和 `/2fa/*` 的周期切换只更新验证码和倒计时，不刷新页面
- 首页和 `/2fa/*` 的自动获取可在前台和后台标签页中运行，达到内部上限后提示手动继续
- 首页和 `/2fa/*` 每次点击“继续获取”都会开始一个新的自动获取周期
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

调试 EdgeOne 静态资源和 Edge Functions 使用：

```bash
npm run dev:edgeone
```

首次使用 EdgeOne CLI 时需要按照终端提示登录并关联 Makers 项目。测试覆盖 RFC 6238 的 SHA1、SHA256、SHA512 官方向量，以及 Worker、EdgeOne、Snippet 的 API 兼容性、请求体限制、异常回退、服务端首屏、首次时间校准、后台恢复、EdgeOne MFA 刷新上限、安全头、跨域限制和 Cloudflare 限流响应。

## 构建与部署

```bash
npm run build
npm run build:edgeone
npm run deploy
```

- `npm run build` 生成 Cloudflare 版本，页面显示“Cloudflare 边缘服务”。
- `npm run build:edgeone` 生成 EdgeOne 版本，页面显示“Tencent EdgeOne 边缘服务”。
- `npm run deploy` 仍只构建并部署 Cloudflare Worker，不会部署 EdgeOne 或 Snippet。

### Cloudflare Workers

通过 Cloudflare Workers Builds 自动部署时：

- Build command：`npm run build`
- Deploy command：`npx wrangler deploy`
- Production branch：`main`

不要把 Dashboard 的 Deploy command 改成 `npm run deploy`，否则会在 Cloudflare 已完成 Build command 后重复构建。

`wrangler.jsonc` 已配置：

- 关闭生产 `workers.dev` 地址和版本预览地址，后续部署不会将它们重新开启
- Static Assets 使用 asset-first，只有 `/api/*`、`/2fa`、`/2fa/*` 优先运行 Worker
- 首页允许浏览器缓存 1 小时并支持 1 天 `stale-while-revalidate`
- 带 hash 的 `/assets/*` 使用一年 `immutable` 缓存
- 动态验证码 HTML 和 API 响应使用 `private, no-store`
- `/2fa/*` 和进入 Worker 的 `/api/totp` 请求共享每个客户端每分钟 120 次的 Rate Limiting binding；Snippet 正常响应不使用该 binding

建议在 Cloudflare Dashboard 确认 Brotli、HTTP/2 和 HTTP/3 已启用。

浏览器可能因省电、内存回收或系统休眠而彻底冻结后台标签页，这是网页无法绕过的平台行为。本工具不会因 `document.hidden` 主动停止获取；在浏览器仍允许计时器运行时会继续后台更新。页面从冻结状态恢复后，会立即向服务端获取一次最新状态，并重新开始自动获取周期；普通的前后台切换不会重置周期。

相关文档：

- https://developers.cloudflare.com/workers/static-assets/routing/worker-script/
- https://developers.cloudflare.com/workers/runtime-apis/web-crypto/
- https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/
- https://developers.cloudflare.com/workers/ci-cd/builds/git-integration/
- https://developers.cloudflare.com/rules/snippets/

### Tencent EdgeOne Makers

仓库通过 EdgeOne Makers 原生 Git 集成部署，`edgeone.json` 已固定以下构建设置：

- 安装命令：`npm ci`
- 构建命令：`npm run build:edgeone`
- 输出目录：`dist`
- Node.js：`22.17.1`
- 生产分支：`main`

EdgeOne 仅为以下动态路由执行 Edge Function：

```text
/api/totp       支持 POST，其他方法返回 405
/2fa            支持 GET、HEAD，其他方法返回 405
/2fa/           支持 GET、HEAD，其他方法返回 405
/2fa/*          支持 GET、HEAD，其他方法返回 405
/mfa            支持 GET、HEAD，其他方法返回 405
/mfa/           支持 GET、HEAD，其他方法返回 405
/mfa/*          支持 GET、HEAD，其他方法返回 405
```

首页、favicon 和 `/assets/*` 由 Makers 静态资源直接响应，不经过 Edge Function。项目没有配置全站 Middleware 或 SPA fallback，静态页面的安全头与缓存策略通过 `edgeone.json` 管理；动态 HTML 和 API 仍由应用代码返回 `private, no-store`。

EdgeOne 的 `/mfa/*` 由独立 Edge Function 服务端计算并直出极简 HTML，页面不调用 `/api/totp`，正常响应使用 `X-2FA-Engine: mfa-edgeone-v1`。每次打开页面最多自动刷新 5 次；第 5 次刷新得到的验证码过期后，页面提示手动刷新，用户手动刷新后开始新一轮。前后台切换只在验证码过期或时间锚点异常时刷新，普通切回前台不会产生请求。

`snippets/` 下的文件仍是 Cloudflare 专用补丁，不参与 EdgeOne 构建；Cloudflare Snippet 版本的 `/mfa/*` 保持无限刷新。EdgeOne 当前不配置应用内或平台精准限流，Cloudflare 的 Rate Limiting binding 不会被复制到 EdgeOne。

导入仓库后，先使用 Makers 自动生成的 Preview 域名验收，再把 `main` 作为生产环境。免费版当前提供每月 300 万次 Edge Function 执行和 300 万毫秒 CPU 时间，实际额度以 Makers 控制台与官方文档为准。

相关文档：

- https://pages.edgeone.ai/document/edge-functions
- https://pages.edgeone.ai/document/edgeone-json
- https://pages.edgeone.ai/document/configuring-cache
- https://pages.edgeone.ai/document/limits-and-quotas
- https://pages.edgeone.ai/document/build-guide

### Cloudflare Snippet

仓库中的 [`snippets/totp_api_v1.js`](snippets/totp_api_v1.js) 是生产 Snippet 源码。它是独立模块，不依赖 Worker bindings，不记录或持久化密钥。`npm run deploy` 只部署 Worker 和静态资源，不会自动更新 Zone Snippet；修改该文件后必须先运行 `npm test`，再通过 Cloudflare Dashboard 或 API 上传到 `totp_api_v1`。

生产 Snippet rule 位于承载 Cloudflare for SaaS 自定义主机名的 `kaju.pp.ua` Zone，匹配 `2fa.l.cd`、`2fa.rlera.com` 和 `totp.tz.kg`，表达式为：

```text
(http.host in {"2fa.l.cd" "2fa.rlera.com" "totp.tz.kg"} and http.request.uri.path eq "/api/totp" and http.request.method eq "POST")
```

Host、路径和方法由 Snippet rule 决定。Snippet 代码本身不维护 Host 白名单，只处理规则已经交给它的请求；其中的 Origin 校验仅用于确认 `Origin` 与当前请求 URL 同源，不能替代 Host 规则。更换域名或复用 Snippet 时必须同步修改 rule。

Snippet 直接响应使用 `X-2FA-Engine: snippet-v1`。可捕获的非预期异常会最多调用一次现有 Worker，并将响应标记为 `X-2FA-Engine: worker-fallback`。直接进入 Worker、静态资源请求以及平台在执行代码前后强制终止的响应没有该诊断头。前端不依赖此响应头，只检查 HTTP 状态和响应 JSON。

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
/mfa/JBSWY3DPEHPK3PXP
/mfa/JBSWY3DPEHPK3PXP?algorithm=SHA256&digits=8&period=60
```

## 安全说明

- Worker、Edge Function 和 Snippet 只在单次请求内存中使用密钥，不写入 KV、D1 或其他持久化存储
- API 请求体、密钥和验证码不会由应用代码记录
- `/2fa/YOUR_SECRET` 和 `/mfa/YOUR_SECRET` 会让密钥出现在 URL、浏览器历史及部署平台的访问或函数日志中
- 首页保存的密钥仅写入当前浏览器的 `localStorage`，但生成验证码时会发送到当前部署平台的边缘服务
- 所有动态响应均禁止缓存并使用严格 CSP、`no-referrer`、`nosniff` 和防 iframe 响应头
- 请只通过 HTTPS 使用，并妥善保管真实 2FA 密钥
