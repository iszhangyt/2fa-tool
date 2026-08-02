import type { TotpConfig } from "./config.ts";

const DEFAULT_QR_ISSUER = "2FA 验证工具";
const DEFAULT_QR_LABEL = "account";
export const MAX_SECRET_LENGTH = 1024;

export interface TotpPeriod {
  token: string;
  validFrom: number;
  expiresAt: number;
}

export interface TotpSnapshot {
  serverTime: number;
  current: TotpPeriod;
  next: TotpPeriod;
}

export class TotpInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TotpInputError";
  }
}

export function normalizeSecret(secret: string): string {
  return secret.replace(/[\s-]/g, "").replace(/=+$/g, "").toUpperCase();
}

export function validateSecret(secret: string): string {
  const normalized = normalizeSecret(secret);

  if (!normalized) {
    throw new TotpInputError("请输入 2FA 密钥");
  }
  if (normalized.length < 8) {
    throw new TotpInputError("密钥过短，请检查后重试");
  }
  if (normalized.length > MAX_SECRET_LENGTH) {
    throw new TotpInputError("密钥过长，请检查后重试");
  }
  if (!/^[A-Z2-7]+$/.test(normalized)) {
    throw new TotpInputError("密钥格式无效，仅支持 Base32 字符");
  }

  return normalized;
}

function labelPart(value: string, fallback: string): string {
  return (value.trim() || fallback).replace(/:/g, " ");
}

export function createOtpAuthUri(secret: string, config: TotpConfig): string {
  const normalizedSecret = validateSecret(secret);
  const issuer = labelPart(config.issuer, DEFAULT_QR_ISSUER);
  const label = labelPart(config.label, DEFAULT_QR_LABEL);
  const encode = encodeURIComponent;
  const pathLabel = `${encode(issuer)}:${encode(label)}`;
  const params = [
    `secret=${encode(normalizedSecret)}`,
    `issuer=${encode(issuer)}`,
    `algorithm=${encode(config.algorithm)}`,
    `digits=${encode(String(config.digits))}`,
    `period=${encode(String(config.period))}`
  ];

  return `otpauth://totp/${pathLabel}?${params.join("&")}`;
}
