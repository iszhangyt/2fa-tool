import assert from "node:assert/strict";
import test from "node:test";

import { configToDirectQuery } from "../src/shared/config.ts";
import {
  TotpInputError,
  validateSecret
} from "../src/shared/totp.ts";
import {
  generateToken,
  generateTotpSnapshot
} from "../src/server/totp.ts";

function base32Encode(value) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = new TextEncoder().encode(value);
  let bits = 0;
  let buffer = 0;
  let encoded = "";

  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      encoded += alphabet[(buffer >> bits) & 31];
      buffer &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    encoded += alphabet[(buffer << (5 - bits)) & 31];
  }
  return encoded;
}

const secrets = {
  SHA1: base32Encode("12345678901234567890"),
  SHA256: base32Encode("12345678901234567890123456789012"),
  SHA512: base32Encode("1234567890123456789012345678901234567890123456789012345678901234")
};

const vectors = [
  [59, "94287082", "46119246", "90693936"],
  [1111111109, "07081804", "68084774", "25091201"],
  [1111111111, "14050471", "67062674", "99943326"],
  [1234567890, "89005924", "91819424", "93441116"],
  [2000000000, "69279037", "90698825", "38618901"],
  [20000000000, "65353130", "77737706", "47863826"]
];

for (const [seconds, sha1, sha256, sha512] of vectors) {
  test(`RFC 6238 vectors at ${seconds}`, async () => {
    for (const [algorithm, expected] of [
      ["SHA1", sha1],
      ["SHA256", sha256],
      ["SHA512", sha512]
    ]) {
      const config = { algorithm, digits: 8, period: 30, issuer: "", label: "" };
      assert.equal(
        await generateToken(secrets[algorithm], config, seconds * 1000),
        expected
      );
    }
  });
}

test("snapshot reuses one server timestamp for current and next periods", async () => {
  const config = { algorithm: "SHA1", digits: 8, period: 30, issuer: "", label: "" };
  const snapshot = await generateTotpSnapshot(secrets.SHA1, config, 59_000);

  assert.equal(snapshot.serverTime, 59_000);
  assert.equal(snapshot.current.token, "94287082");
  assert.equal(snapshot.current.validFrom, 30_000);
  assert.equal(snapshot.current.expiresAt, 60_000);
  assert.equal(snapshot.next.validFrom, 60_000);
  assert.equal(snapshot.next.expiresAt, 90_000);
  assert.equal(
    snapshot.next.token,
    await generateToken(secrets.SHA1, config, snapshot.next.validFrom)
  );
});

test("secret validation enforces Base32 and the maximum length", () => {
  assert.equal(validateSecret("jbsw ydpe-hpk3pxp="), "JBSWYDPEHPK3PXP");
  assert.throws(() => validateSecret("NOT*BASE32"), TotpInputError);
  assert.throws(() => validateSecret("A".repeat(1025)), TotpInputError);
});

test("direct-page query contains only token-generation settings", () => {
  assert.equal(
    configToDirectQuery({
      algorithm: "SHA256",
      digits: 8,
      period: 60,
      issuer: "Example",
      label: "user@example.com"
    }),
    "?algorithm=SHA256&digits=8&period=60"
  );
});
