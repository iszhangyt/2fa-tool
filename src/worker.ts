interface Env {
  ASSETS: {
    fetch(request: Request): Promise<Response>;
  };
}

const IMMUTABLE_ASSET_CACHE = "public, max-age=31536000, immutable";
const SHORT_STATIC_CACHE = "public, max-age=86400";
const HTML_CACHE = "private, max-age=60";
const ERROR_CACHE = "no-store";

function cacheControlForPath(pathname: string, status: number): string {
  if (status >= 400) {
    return ERROR_CACHE;
  }

  if (pathname === "/index.html" || pathname === "/2fa/index.html") {
    return HTML_CACHE;
  }

  if (pathname.startsWith("/assets/")) {
    return IMMUTABLE_ASSET_CACHE;
  }

  return SHORT_STATIC_CACHE;
}

async function fetchAsset(
  request: Request,
  env: Env,
  assetPathname: string
): Promise<Response> {
  const assetUrl = new URL(assetPathname, request.url);
  const response = await env.ASSETS.fetch(new Request(assetUrl, request));
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", cacheControlForPath(assetPathname, response.status));

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/") {
      return fetchAsset(request, env, "/index.html");
    }

    if (url.pathname === "/2fa" || url.pathname.startsWith("/2fa/")) {
      return fetchAsset(request, env, "/2fa/index.html");
    }

    const response = await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", cacheControlForPath(url.pathname, response.status));

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers
    });
  }
};
