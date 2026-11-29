// Client for the Encryptoglyph /v2 service (EG-05). Node >= 24, global fetch, no deps.
//
//   import { ServiceClient } from "@godesk/encryptoglyph/service";
//   const eg = new ServiceClient(process.env.EG_URL, { tokenFile: "/run/secrets/eg-token" });
//   const dk = await eg.datakey("gitgoat/tokens", { table: "forge_tokens" });
//   // encrypt locally with dk.dek (Keyring), store dk.wrappedDek beside the data
//   const dek = await eg.decryptDatakey("gitgoat/tokens", dk.wrappedDek, { table: "forge_tokens" });
//
// Unwrapped DEKs are cached in memory (default 300 s), so a short service outage does
// not take the app down.
import { readFileSync } from "node:fs";

export class ServiceError extends Error {
  constructor(status, error) {
    super(`${status}: ${error}`);
    this.status = status;
    this.error = error;
  }
}

function ctx(c = {}) {
  return {
    table: c.table ?? "default",
    record_id: c.recordId ?? c.record_id ?? "-",
    field: c.field ?? "",
    schema_version: c.schemaVersion ?? c.schema_version ?? 1,
  };
}

export class ServiceClient {
  #token;
  #cache = new Map();

  constructor(baseUrl, { token = "", tokenFile = "", timeoutMs = 5000, dekCacheTtlMs = 300000, dekCacheMaxUses = 100000 } = {}) {
    if (tokenFile) token = readFileSync(tokenFile, "utf8").trim();
    if (!token.startsWith("egs_")) throw new Error("service token must start with egs_");
    if (!baseUrl) throw new Error("baseUrl required");
    this.base = baseUrl.replace(/\/+$/, "");
    this.#token = token;
    this.timeoutMs = timeoutMs;
    this.ttl = dekCacheTtlMs;
    // EG-13: a cached DEK is also dropped after this many hits (AWS ESDK-style max uses).
    this.maxUses = dekCacheMaxUses;
  }

  async #call(method, path, body) {
    let res;
    try {
      res = await fetch(this.base + path, {
        method,
        headers: { authorization: `Bearer ${this.#token}`, "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      throw new ServiceError(0, "encryptoglyph unreachable");
    }
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = {}; }
    if (!res.ok) throw new ServiceError(res.status, data.error ?? "error");
    return data;
  }

  whoami() { return this.#call("GET", "/v2/whoami"); }
  getKey(keyId) { return this.#call("GET", `/v2/keys/${keyId}`); }
  rotate(keyId) { return this.#call("POST", `/v2/keys/${keyId}/rotate`); }
  createKey(keyId, tenant, purpose, rotationDays = null) {
    return this.#call("POST", "/v2/keys", { key_id: keyId, tenant, purpose, rotation_days: rotationDays });
  }

  async ensureKey(keyId, tenant, purpose, rotationDays = null) {
    try { return await this.getKey(keyId); } catch (e) { if (e.status !== 404) throw e; }
    try { return await this.createKey(keyId, tenant, purpose, rotationDays); } catch (e) {
      if (e.status === 409) return this.getKey(keyId);
      throw e;
    }
  }

  #remember(k, dek) {
    if (this.ttl > 0) this.#cache.set(k, { dek, until: Date.now() + this.ttl, uses: 0 });
  }

  async datakey(keyId, context) {
    const c = ctx(context);
    const out = await this.#call("POST", "/v2/datakey", { key_id: keyId, context: c });
    const dek = Buffer.from(out.dek_b64, "base64");
    this.#remember(JSON.stringify([keyId, out.wrapped_dek, c]), dek);
    return { keyId: out.key_id, kid: out.kid, dek, wrappedDek: out.wrapped_dek };
  }

  async decryptDatakey(keyId, wrappedDek, context) {
    const c = ctx(context);
    const k = JSON.stringify([keyId, wrappedDek, c]);
    const hit = this.#cache.get(k);
    if (hit && hit.until > Date.now() && (this.maxUses <= 0 || hit.uses < this.maxUses)) {
      hit.uses += 1;
      return hit.dek;
    }
    this.#cache.delete(k);
    const out = await this.#call("POST", "/v2/datakey/decrypt", { key_id: keyId, wrapped_dek: wrappedDek, context: c });
    const dek = Buffer.from(out.dek_b64, "base64");
    this.#remember(k, dek);
    return dek;
  }

  async wrap(keyId, plaintext, context) {
    const out = await this.#call("POST", "/v2/wrap", {
      key_id: keyId, plaintext_b64: Buffer.from(plaintext).toString("base64"), context: ctx(context),
    });
    return out.ciphertext_b64;
  }

  async unwrap(keyId, ciphertextB64, context) {
    const out = await this.#call("POST", "/v2/unwrap", { key_id: keyId, ciphertext_b64: ciphertextB64, context: ctx(context) });
    return { plaintext: Buffer.from(out.plaintext_b64, "base64"), needsRewrap: Boolean(out.needs_rewrap) };
  }

  async rewrap(keyId, ciphertextB64, context) {
    const out = await this.#call("POST", "/v2/rewrap", { key_id: keyId, ciphertext_b64: ciphertextB64, context: ctx(context) });
    return { ciphertext: out.ciphertext_b64, rewrapped: Boolean(out.rewrapped) };
  }
}
