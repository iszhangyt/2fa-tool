import type { TotpAlgorithm, TotpConfig } from "./config";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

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

function decodeBase32(secret: string): Uint8Array {
  const normalized = validateSecret(secret);
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) {
      throw new TotpInputError("密钥格式无效，仅支持 Base32 字符");
    }

    value = (value << 5) | index;
    bits += 5;

    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }

  return new Uint8Array(bytes);
}

function counterToBytes(counter: number): Uint8Array {
  const bytes = new Uint8Array(8);
  let value = BigInt(counter);

  for (let index = bytes.length - 1; index >= 0; index--) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }

  return bytes;
}

function algorithmToHashName(algorithm: TotpAlgorithm): string {
  switch (algorithm) {
    case "SHA256":
      return "SHA-256";
    case "SHA512":
      return "SHA-512";
    case "SHA1":
    default:
      return "SHA-1";
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function hmac(
  secretBytes: Uint8Array,
  counterBytes: Uint8Array,
  algorithm: TotpAlgorithm
): Promise<Uint8Array> {
  if (!globalThis.crypto?.subtle) {
    throw new TotpInputError("当前浏览器不支持 Web Crypto，无法生成验证码");
  }

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(secretBytes),
    {
      name: "HMAC",
      hash: algorithmToHashName(algorithm)
    },
    false,
    ["sign"]
  );
  const signature = await globalThis.crypto.subtle.sign(
    "HMAC",
    key,
    toArrayBuffer(counterBytes)
  );

  return new Uint8Array(signature);
}

export async function generateToken(
  secret: string,
  config: TotpConfig,
  timestamp = Date.now()
): Promise<string> {
  const secretBytes = decodeBase32(secret);
  const signature = await hmac(
    secretBytes,
    counterToBytes(timeCounter(config, timestamp)),
    config.algorithm
  );
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) * 0x1000000) +
    ((signature[offset + 1] & 0xff) << 16) +
    ((signature[offset + 2] & 0xff) << 8) +
    (signature[offset + 3] & 0xff);

  return String(binary % 10 ** config.digits).padStart(config.digits, "0");
}

export function createOtpAuthUri(secret: string, config: TotpConfig): string {
  const normalizedSecret = validateSecret(secret);
  const issuer = config.issuer.trim();
  const label = config.label.trim();
  const encode = encodeURIComponent;
  const pathLabel =
    issuer && label
      ? `${encode(issuer)}:${encode(label)}`
      : encode(label || issuer);
  const params = [
    `secret=${encode(normalizedSecret)}`,
    `algorithm=${encode(config.algorithm)}`,
    `digits=${encode(String(config.digits))}`,
    `period=${encode(String(config.period))}`
  ];

  if (issuer) {
    params.push(`issuer=${encode(issuer)}`);
  }

  return `otpauth://totp/${pathLabel}?${params.join("&")}`;
}

export function remainingSeconds(config: TotpConfig, timestamp = Date.now()): number {
  const epochSeconds = Math.floor(timestamp / 1000);
  const elapsed = epochSeconds % config.period;
  return elapsed === 0 ? config.period : config.period - elapsed;
}

export function timeCounter(config: TotpConfig, timestamp = Date.now()): number {
  return Math.floor(Math.floor(timestamp / 1000) / config.period);
}

export function remainingPercent(config: TotpConfig, timestamp = Date.now()): number {
  return (remainingSeconds(config, timestamp) / config.period) * 100;
}
