import type { TotpAlgorithm, TotpConfig } from "../shared/config.ts";
import {
  validateSecret,
  type TotpPeriod,
  type TotpSnapshot
} from "../shared/totp.ts";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function decodeBase32(secret: string): Uint8Array {
  const normalized = validateSecret(secret);
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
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

async function importHmacKey(
  secretBytes: Uint8Array,
  algorithm: TotpAlgorithm
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer(secretBytes),
    {
      name: "HMAC",
      hash: algorithmToHashName(algorithm)
    },
    false,
    ["sign"]
  );
}

async function signCounter(
  key: CryptoKey,
  counter: number
): Promise<Uint8Array> {
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    toArrayBuffer(counterToBytes(counter))
  );
  return new Uint8Array(signature);
}

function truncateToken(signature: Uint8Array, digits: number): string {
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) * 0x1000000) +
    ((signature[offset + 1] & 0xff) << 16) +
    ((signature[offset + 2] & 0xff) << 8) +
    (signature[offset + 3] & 0xff);

  return String(binary % 10 ** digits).padStart(digits, "0");
}

function timeCounter(config: TotpConfig, timestamp: number): number {
  return Math.floor(Math.floor(timestamp / 1000) / config.period);
}

function periodForCounter(
  token: string,
  counter: number,
  periodSeconds: number
): TotpPeriod {
  const validFrom = counter * periodSeconds * 1000;
  return {
    token,
    validFrom,
    expiresAt: validFrom + periodSeconds * 1000
  };
}

export async function generateToken(
  secret: string,
  config: TotpConfig,
  timestamp: number
): Promise<string> {
  const secretBytes = decodeBase32(secret);
  const key = await importHmacKey(secretBytes, config.algorithm);
  const signature = await signCounter(key, timeCounter(config, timestamp));
  return truncateToken(signature, config.digits);
}

export async function generateTotpSnapshot(
  secret: string,
  config: TotpConfig,
  timestamp: number
): Promise<TotpSnapshot> {
  const secretBytes = decodeBase32(secret);
  const counter = timeCounter(config, timestamp);
  const key = await importHmacKey(secretBytes, config.algorithm);
  const [currentSignature, nextSignature] = await Promise.all([
    signCounter(key, counter),
    signCounter(key, counter + 1)
  ]);

  return {
    serverTime: timestamp,
    current: periodForCounter(
      truncateToken(currentSignature, config.digits),
      counter,
      config.period
    ),
    next: periodForCounter(
      truncateToken(nextSignature, config.digits),
      counter + 1,
      config.period
    )
  };
}
