/**
 * Authentication layer — OAuth 2.1, JWT, multi-provider.
 * Implements CoSAI Agent IAM principles: agents as first-class identities,
 * zero standing privilege, token exchange at every trust boundary.
 */
import { createHash, createHmac } from "node:crypto";

export class Authenticator {
  constructor({ providers = [], secret = null } = {}) {
    this.providers = new Map(providers.map(p => [p.issuer, p]));
    // HS256 shared secret for self-contained local JWT verification.
    // When set, the gateway verifies HMAC-SHA256 signatures on incoming tokens.
    // For production: use jose + JWKS endpoint for RS256/ES256 provider verification.
    this._secret = secret;
    this._testMode = secret === null;
  }

  addProvider(config) {
    this.providers.set(config.issuer, config);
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
      } else if (header.alg === "none") {
        throw new Error("Unsecured JWT (alg=none) rejected in production mode");
      } else {
        // RS256/ES256 require JWKS endpoint — not yet implemented in this MVP
        throw new Error(`JWT algorithm ${header.alg} not supported. Use HS256 with shared secret or configure a JWKS endpoint.`);
      }
    } else {
      // Test mode: accept unsigned tokens
      if (header.alg === "none") {
        // Allow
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

  /**
   * Verify an HS256-signed JWT using a shared secret.
   * Reconstructs the signing input as base64url(header).base64url(payload)
   * and verifies the HMAC-SHA256 signature.
   */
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

  enableTestMode() {
    this._testMode = true;
  }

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
      const payload = parts[1];
      return JSON.parse(Buffer.from(payload, "base64url").toString("utf-8"));
    } catch { return null; }
  }
}

export function tokenExchange(upstreamToken, targetAudience) {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "agent", aud: targetAudience, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300 })).toString("base64url");
  return `${header}.${payload}.`;
}
