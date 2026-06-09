export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";
export type TotpDigits = 6 | 7 | 8;

export interface TotpConfig {
  algorithm: TotpAlgorithm;
  digits: TotpDigits;
  period: number;
  issuer: string;
  label: string;
}

export interface RawTotpConfig {
  algorithm?: unknown;
  digits?: unknown;
  period?: unknown;
  issuer?: unknown;
  label?: unknown;
}

export const DEFAULT_CONFIG: TotpConfig = {
  algorithm: "SHA1",
  digits: 6,
  period: 30,
  issuer: "",
  label: ""
};

const ALGORITHMS: TotpAlgorithm[] = ["SHA1", "SHA256", "SHA512"];
const DIGITS: TotpDigits[] = [6, 7, 8];

export function normalizeAlgorithm(value: unknown): TotpAlgorithm | null {
  if (typeof value !== "string") {
    return null;
  }

  const normalized = value.replace("-", "").toUpperCase();
  return ALGORITHMS.includes(normalized as TotpAlgorithm)
    ? (normalized as TotpAlgorithm)
    : null;
}

export function normalizeDigits(value: unknown): TotpDigits | null {
  const digits = Number(value);
  return DIGITS.includes(digits as TotpDigits) ? (digits as TotpDigits) : null;
}

export function normalizePeriod(value: unknown): number | null {
  const period = Number(value);
  if (!Number.isInteger(period) || period < 10 || period > 300) {
    return null;
  }

  return period;
}

export function normalizeConfig(value: RawTotpConfig = {}): TotpConfig {
  return {
    algorithm: normalizeAlgorithm(value.algorithm) ?? DEFAULT_CONFIG.algorithm,
    digits: normalizeDigits(value.digits) ?? DEFAULT_CONFIG.digits,
    period: normalizePeriod(value.period) ?? DEFAULT_CONFIG.period,
    issuer:
      typeof value.issuer === "string" && value.issuer.trim()
        ? value.issuer.trim()
        : DEFAULT_CONFIG.issuer,
    label:
      typeof value.label === "string" && value.label.trim()
        ? value.label.trim()
        : DEFAULT_CONFIG.label
  };
}

export function parseConfigFromSearch(search: URLSearchParams): TotpConfig {
  return normalizeConfig({
    algorithm: search.get("algorithm") ?? undefined,
    digits: search.get("digits") ?? undefined,
    period: search.get("period") ?? undefined,
    issuer: search.get("issuer") ?? undefined,
    label: search.get("label") ?? undefined
  });
}

export function configToQuery(config: TotpConfig, includeDefaults = false): string {
  const normalized = normalizeConfig(config);
  const params = new URLSearchParams();

  if (includeDefaults || normalized.algorithm !== DEFAULT_CONFIG.algorithm) {
    params.set("algorithm", normalized.algorithm);
  }
  if (includeDefaults || normalized.digits !== DEFAULT_CONFIG.digits) {
    params.set("digits", String(normalized.digits));
  }
  if (includeDefaults || normalized.period !== DEFAULT_CONFIG.period) {
    params.set("period", String(normalized.period));
  }
  if (includeDefaults || normalized.issuer !== DEFAULT_CONFIG.issuer) {
    params.set("issuer", normalized.issuer);
  }
  if (includeDefaults || normalized.label !== DEFAULT_CONFIG.label) {
    params.set("label", normalized.label);
  }

  const query = params.toString();
  return query ? `?${query}` : "";
}

export function configSummary(config: TotpConfig): string {
  const normalized = normalizeConfig(config);
  return `${normalized.algorithm} · ${normalized.digits} 位 · ${normalized.period} 秒`;
}
