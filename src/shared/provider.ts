export const CLOUDFLARE_SERVICE_NAME = "Cloudflare 边缘服务";
export const EDGEONE_SERVICE_NAME = "Tencent EdgeOne 边缘服务";

export function browserServiceName(mode: string): string {
  return mode === "edgeone"
    ? EDGEONE_SERVICE_NAME
    : CLOUDFLARE_SERVICE_NAME;
}
