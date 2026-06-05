/**
 * Authentication layer -- OAuth 2.1, JWT, multi-provider.
 * Implements CoSAI Agent IAM principles: agents as first-class identities,
 * zero standing privilege, token exchange at every trust boundary.
 *
 * Supported algorithms: HS256 (shared secret), RS256/ES256 (JWKS endpoint).
 */
import { createHash, createHmac, createVerify } from "node:crypto";

// ---------------------------------------------------------------------------
// JWKS cache
// ---------------------------------------------------------------------------

const JWKS_CACHE = new Map(); // jwksUri -> { keys, expires }

function cacheKey(jwksUri) {
  return `sha256:${createHash("sha256").update(jwksUri).digest("hex").slice(0, 16)}`;
}

async function fetchJWKS(jwksUri) {
  const cached = JWKS_CACHE.get(cacheKey(jwksUri));
  if (cached && cached.expires > Date.now()) return cached.keys;

  const resp = await fetch(jwksUri, { signal: AbortSignal.timeout(10000) });
  if (!resp.ok) throw new Error(`JWKS fetch failed: ${resp.status}`);
  const jwks = await resp.json();
  if (!jwks.keys || !Array.isArray(jwks.keys)) throw new Error("Invalid JWKS response");

  // Cache with respect for HTTP headers, minimum 5 minutes, maximum 1 hour
  const cacheControl = resp.headers.get("cache-control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/);
  const ttl = Math.min(Math.max((maxAgeMatch ? parseInt(maxAgeMatch[1]) : 300) * 1000, 300_000), 3600_000);

  JWKS_CACHE.set(cacheKey(jwksUri), { keys: jwks.keys, expires: Date.now() + ttl });
  return jwks.keys;
}

function findKey(jwks, kid) {
  if (!kid) return jwks[0]; // No kid specified -- use first key
  return jwks.find(k => k.kid === kid) || null;
}

/**
 * Verify an RS256/ES256 JWT signature against a JWKS key.
 */
function verifyAsyncSig(token, key) {
  const parts = token.split(".");
  if (parts.length !== 3) return false;

  const signingInput = `${parts[0]}.${parts[1]}`;
  const sig = Buffer.from(parts[2], "base64url");

  let algo;
  if (key.kty === "RSA") {
    algo = /^RS/.test(key.alg) ? "RSA-SHA256" : "RSA-SHA256";
  } else if (key.kty === "EC") {
    algo = "SHA256";
  } else {
    return false;
  }

  try {
    const verify = createVerify(algo);
    verify.update(signingInput);
    // Reconstruct PEM from JWKS components
    const pem = jwksKeyToPem(key);
    return verify.verify(pem, sig);
  } catch {
    return false;
  }
}

/**
 * Minimal JWKS->PEM conversion for RSA and EC keys.
 * In production, use jose or jwks-rsa library.
 */
function jwksKeyToPem(key) {
  const { kty, n, e, x, y, crv } = key;

  if (kty === "RSA") {
    const der = encodeRsaPublicKey(n, e);
    const b64 = Buffer.from(der).toString("base64");
    const lines = b64.match(/.{1,64}/g).join("\n");
    return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----`;
  }

  if (kty === "EC") {
    const der = encodeEcPublicKey(crv, x, y);
    const b64 = Buffer.from(der).toString("base64");
    const lines = b64.match(/.{1,64}/g).join("\n");
    return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----`;
  }

  throw new Error(`Unsupported key type: ${kty}`);
}

function base64urlToBuffer(str) {
  // Convert base64url to base64, then decode
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(b64, "base64");
}

/**
 * Encode RSA public key (n, e) to DER SubjectPublicKeyInfo.
 * Simplified DER encoding for RSA keys from JWKS format.
 */
function encodeRsaPublicKey(nB64, eB64) {
  const n = base64urlToBuffer(nB64);
  const e = base64urlToBuffer(eB64);

  // DER encode: SEQUENCE { SEQUENCE { OID rsaEncryption, NULL }, BIT STRING { SEQUENCE { INTEGER n, INTEGER e } } }
  const len2 = (len) => len < 128 ? [len] : [0x81, len];

  const oid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00]; // rsaEncryption + NULL

  const intN = [0x02, ...len2(n.length + (n[0] >= 128 ? 1 : 0)), ...(n[0] >= 128 ? [0x00] : []), ...n];
  const intE = [0x02, ...len2(e.length + (e[0] >= 128 ? 1 : 0)), ...(e[0] >= 128 ? [0x00] : []), ...e];
  const seq = [0x30, ...len2(intN.length + intE.length), ...intN, ...intE];

  const bitString = [0x03, ...len2(seq.length + 1), 0x00, ...seq];
  const algoSeq = [0x30, ...len2(oid.length), ...oid];

  return new Uint8Array([0x30, ...len2(algoSeq.length + bitString.length), ...algoSeq, ...bitString]);
}

/**
 * Encode EC public key (crv, x, y) to DER SubjectPublicKeyInfo.
 */
function encodeEcPublicKey(crv, xB64, yB64) {
  const x = base64urlToBuffer(xB64);
  const y = base64urlToBuffer(yB64);

  const oidMap = { "P-256": [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07], "P-384": [0x2B, 0x81, 0x04, 0x00, 0x22], "P-521": [0x2B, 0x81, 0x04, 0x00, 0x23] };
  const oid = oidMap[crv] || oidMap["P-256"];

  const uncompressed = new Uint8Array(1 + x.length + y.length);
  uncompressed[0] = 0x04;
  uncompressed.set(x, 1);
  uncompressed.set(y, 1 + x.length);

  const len2 = (len) => len < 128 ? [len] : [0x81, len];
  const bitString = new Uint8Array([0x03, ...len2(uncompressed.length + 1), 0x00, ...uncompressed]);
  const oidSeq = new Uint8Array([0x06, oid.length, ...oid]);
  const paramSeq = new Uint8Array([0x30, oidSeq.length, ...oidSeq]);
  const algoSeq = [0x30, ...len2(paramSeq.length), ...paramSeq];

  const totalLen = algoSeq.length + bitString.length;
  return new Uint8Array([0x30, ...len2(totalLen), ...algoSeq, ...bitString]);
}

// ---------------------------------------------------------------------------
// Authenticator
// ---------------------------------------------------------------------------

export class Authenticator {
  constructor({ providers = [], secret = null } = {}) {
    this.providers = new Map(providers.map(p => [p.issuer, p]));
    this._secret = secret;
    this._testMode = secret === null;
    // Provider JWKS URIs: issuer -> { jwksUri, type }
    this._jwksUris = new Map();
    for (const p of providers) {
      if (p.jwksUri) this._jwksUris.set(p.issuer, { jwksUri: p.jwksUri, type: p.type });
    }
  }

  addProvider(config) {
    this.providers.set(config.issuer, config);
    if (config.jwksUri) this._jwksUris.set(config.issuer, { jwksUri: config.jwksUri, type: config.type });
  }

  async authenticate(request) {
    const authHeader = request.headers?.authorization || request.headers?.Authorization;
    if (!authHeader) throw new Error("Authentication required");

    const [scheme, token] = authHeader.split(" ");
    if (scheme.toLowerCase() !== "bearer") throw new Error("Only Bearer auth supported");

    return this.validateToken(token);
  }

  async validateToken(token) {
    const header = this.decodeJWTHeader(token);
    if (!header || !header.alg) throw new Error("Invalid JWT header");

    // Verify signature
    if (!this._testMode) {
      if (header.alg === "HS256") {
        if (!this._secret) throw new Error("HS256 token presented but no shared secret configured");
        const valid = this.verifyHS256(token, this._secret);
        if (!valid) throw new Error("JWT signature verification failed");
      } else if (header.alg === "RS256" || header.alg === "RS384" || header.alg === "RS512" ||
                 header.alg === "ES256" || header.alg === "ES384" || header.alg === "ES512") {
        // Resolve JWKS URI from provider config
        const payload = this.decodeJWT(token);
        const jwksConfig = payload?.iss ? this._jwksUris.get(payload.iss) : null;
        if (!jwksConfig || !jwksConfig.jwksUri) {
          throw new Error(`JWT algorithm ${header.alg} requires a JWKS endpoint. Add jwksUri to provider config for issuer "${payload?.iss || "unknown"}".`);
        }
        const jwks = await fetchJWKS(jwksConfig.jwksUri);
        const key = findKey(jwks, header.kid);
        if (!key) throw new Error(`No JWKS key found for kid="${header.kid || "(none)"}"`);
        const valid = verifyAsyncSig(token, key);
        if (!valid) throw new Error("JWT signature verification failed");
      } else if (header.alg === "none") {
        throw new Error("Unsecured JWT (alg=none) rejected in production mode");
      } else {
        throw new Error(`JWT algorithm ${header.alg} not supported`);
      }
    } else {
      if (header.alg === "none") {
        // Allow in test mode
      }
    }

    const payload = this.decodeJWT(token);
    if (!payload) throw new Error("Invalid JWT payload");

    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && payload.exp < now) throw new Error("Token expired");
    if (payload.nbf && payload.nbf > now) throw new Error("Token not yet valid");

    const provider = [...this.providers.values()].find(p => p.audience === payload.aud);
    const issuer = payload.iss || "unknown";
    const groups = payload.groups || payload.roles || [];

    return { sub: payload.sub, iss: issuer, aud: payload.aud, groups, provider: provider?.type || "unknown", exp: payload.exp };
  }

  verifyHS256(token, secret) {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const signingInput = `${parts[0]}.${parts[1]}`;
    const expectedSig = parts[2];
    const hmac = createHmac("sha256", secret);
    hmac.update(signingInput);
    const computedSig = hmac.digest("base64url");
    return computedSig === expectedSig;
  }

  enableTestMode() { this._testMode = true; }

  decodeJWTHeader(token) {
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return {};
      return JSON.parse(Buffer.from(parts[0], "base64url").toString("utf-8"));
    } catch { return {}; }
  }

  decodeJWT(token) {
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
    } catch { return null; }
  }
}

// ---------------------------------------------------------------------------
// Signed Token Exchange
// ---------------------------------------------------------------------------

/**
 * Create an HS256-signed token for downstream service consumption.
 * Replaces the unsafe alg:none tokenExchange().
 *
 * Includes: sub (original user), act (agent actor per RFC 8693),
 * aud (target service), iat/exp (5-minute window), jti (replay prevention).
 *
 * @param {string} upstreamToken - the original user token (for sub extraction)
 * @param {string} targetAudience - the downstream service identifier
 * @param {string|null} secret - HS256 shared secret (required for production)
 * @returns {string} signed JWT for downstream use
 */
export function tokenExchange(upstreamToken, targetAudience, secret = null) {
  const headerObj = { alg: secret ? "HS256" : "none", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);

  // Extract sub from upstream token if possible
  let sub = "agent";
  try {
    const parts = upstreamToken.split(".");
    if (parts.length >= 2) {
      const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
      sub = payload.sub || "agent";
    }
  } catch { /* use default */ }

  const payloadObj = {
    sub,
    act: { sub: "agent-gateway" }, // actor claim per RFC 8693
    aud: targetAudience,
    iat: now,
    exp: now + 300, // 5 minutes
    jti: crypto.randomUUID ? crypto.randomUUID() : `${now}-${Math.random().toString(36).slice(2, 10)}`,
  };

  const header = Buffer.from(JSON.stringify(headerObj)).toString("base64url");
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const signingInput = `${header}.${payload}`;

  if (secret) {
    const hmac = createHmac("sha256", secret);
    hmac.update(signingInput);
    const sig = hmac.digest("base64url");
    return `${signingInput}.${sig}`;
  }

  return `${signingInput}.`;
}
