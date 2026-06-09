import * as OTPAuth from "otpauth";
import type { TotpConfig } from "./config";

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
  if (!/^[A-Z2-7]+$/.test(normalized)) {
    throw new TotpInputError("密钥格式无效，仅支持 Base32 字符");
  }

  return normalized;
}

function createTotp(secret: string, config: TotpConfig): OTPAuth.TOTP {
  const normalized = validateSecret(secret);

  return new OTPAuth.TOTP({
    issuer: config.issuer,
    label: config.label,
    algorithm: config.algorithm,
    digits: config.digits,
    period: config.period,
    secret: OTPAuth.Secret.fromBase32(normalized)
  });
}

export function generateToken(
  secret: string,
  config: TotpConfig,
  timestamp = Date.now()
): string {
  return createTotp(secret, config).generate({ timestamp });
}

export function createOtpAuthUri(secret: string, config: TotpConfig): string {
  return createTotp(secret, config).toString();
}

export function remainingSeconds(config: TotpConfig, timestamp = Date.now()): number {
  const epochSeconds = Math.floor(timestamp / 1000);
  const elapsed = epochSeconds % config.period;
  return elapsed === 0 ? config.period : config.period - elapsed;
}

export function remainingPercent(config: TotpConfig, timestamp = Date.now()): number {
  return (remainingSeconds(config, timestamp) / config.period) * 100;
}
