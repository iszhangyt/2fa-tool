# 2FA 验证工具

一个可部署到 Cloudflare Workers Static Assets 的在线 TOTP/2FA 验证码工具。验证码在浏览器本地计算，密钥不会上传到服务器。

## 功能

- 生成 TOTP 验证码，支持 SHA1、SHA256、SHA512
- 支持 6、7、8 位验证码和 10 到 300 秒周期
- 支持生成验证器二维码
- 支持本地保存密钥和账号名
- 支持独立页面 `/2fa/YOUR_SECRET`
- 支持 GET 参数：`algorithm`、`digits`、`period`、`issuer`、`label`

## 本地开发

```bash
npm ci
npm run dev
```

Vite 会监听所有地址，方便通过局域网或 TUN 模式访问。

## 构建

```bash
npm run build
```

构建产物会生成到 `dist/`，该目录不需要提交到 GitHub。

## Cloudflare Workers 自动部署（推荐）

将仓库推送到 GitHub 后，在 Cloudflare Dashboard 中连接这个仓库即可自动部署。

大部分设置 Cloudflare 会自动填充或使用默认值，通常只需要确认这些项：

- Root directory：一般保持默认仓库根目录；不是 monorepo 时通常不用改
- Build command：确认是 `npm run build`；如果没有自动识别，请手动填写
- Deploy command：保持默认 `npx wrangler deploy` 即可
- Production branch：一般默认是 `main`

Cloudflare Workers Builds 会在你 push 到生产分支时自动构建并部署。Cloudflare 官方文档说明，Git integration 支持连接 GitHub/GitLab 仓库，并在每次 push 后自动部署；Workers Builds 的 deploy command 默认是 `npx wrangler deploy`。

不要把 Cloudflare Dashboard 里的 Deploy command 改成 `npm run deploy`。Dashboard 已经单独执行 Build command，如果再使用 `npm run deploy` 会重复构建一次。

相关文档：

- https://developers.cloudflare.com/workers/ci-cd/builds/git-integration/
- https://developers.cloudflare.com/workers/ci-cd/builds/configuration/

## 本地手动部署（可选）

只有当你想从自己的电脑手动部署时，才需要登录 Wrangler。

Wrangler 是 Cloudflare 的命令行工具。登录：

```bash
npx wrangler login
```

手动部署：

```bash
npm run deploy
```

`wrangler.jsonc` 已配置：

- `assets.directory = "./dist"`
- `assets.binding = "ASSETS"`
- `assets.html_handling = "none"`
- `assets.run_worker_first = true`
- `/2fa` 和 `/2fa/*` 由 Worker 返回独立验证码页面
- HTML 页面使用 60 秒浏览器私有缓存，带 hash 的 `/assets/*` 使用一年 `immutable` 缓存

## URL 示例

```text
/2fa/JBSWY3DPEHPK3PXP
/2fa/JBSWY3DPEHPK3PXP?algorithm=SHA256&digits=8&period=60
```

## 安全说明

- 所有验证码计算都在浏览器本地完成
- 保存的密钥仅写入当前浏览器的 `localStorage`
- 清除浏览器缓存或本地存储后，保存的密钥无法恢复
- 请勿在公共环境暴露真实 2FA 密钥
