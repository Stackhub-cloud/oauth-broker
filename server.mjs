// Copyright 2026 Infranet Technologies, PBC
// Author: Ashish Thakwani
// SPDX-License-Identifier: BUSL-1.1

import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

const client = "microstacks-inbox";
const opaque = /^[A-Za-z0-9_-]{43}$/;
const verifier = /^[A-Za-z0-9._~-]{43,128}$/;
const scopes = new Set([
  "openid", "email", "profile",
  "https://www.googleapis.com/auth/userinfo.email",
  "https://www.googleapis.com/auth/userinfo.profile",
  "https://www.googleapis.com/auth/gmail.modify",
  "https://www.googleapis.com/auth/gmail.settings.basic",
]);
const random = () => randomBytes(32).toString("base64url");
const hash = (value) => createHash("sha256").update(value).digest();
const equal = (left, right) => left.length === right.length && timingSafeEqual(left, right);
const valid = (value, pattern) => typeof value === "string" && pattern.test(value);
const matches = (left, right) => equal(Buffer.from(left), Buffer.from(right));
const noStore = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" };

function json(res, status, value) {
  res.writeHead(status, { ...noStore, "Content-Type": "application/json" });
  res.end(JSON.stringify(value));
}

function completion(res, status) {
  res.writeHead(status, {
    ...noStore, "Content-Type": "text/plain; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  });
  res.end(status === 200 ? "You can close this tab and return to Inbox." : "This sign-in attempt is no longer available. Return to Inbox to try again.");
}

async function body(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 16 * 1024) throw new Error("request too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export function createBroker({
  origin, googleClientId, googleClientSecret, key,
  fetchGoogle = fetch, now = Date.now, maxAttempts = 1024,
}) {
  const publicUrl = new URL(origin);
  if (publicUrl.protocol !== "https:" || publicUrl.origin !== origin ||
      !googleClientId || !googleClientSecret || key.length !== 32) {
    throw new Error("Set a public HTTPS broker origin, Google Web client credentials, and a 32-byte sealing key");
  }
  const redirectUri = origin + "/oauth/google/callback";
  const attempts = new Map();
  const states = new Map();
  const lifetime = 5 * 60 * 1000;

  function remove(id) {
    states.delete(attempts.get(id)?.state);
    attempts.delete(id);
  }

  function seal(token, installation) {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(installation);
    const encrypted = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
    return "ib1." + Buffer.concat([nonce, cipher.getAuthTag(), encrypted]).toString("base64url");
  }

  function unseal(handle, installation) {
    if (!valid(handle, /^ib1\.[A-Za-z0-9_-]{40,8192}$/)) return null;
    try {
      const raw = Buffer.from(handle.slice(4), "base64url");
      const cipher = createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
      cipher.setAuthTag(raw.subarray(12, 28));
      cipher.setAAD(installation);
      return Buffer.concat([cipher.update(raw.subarray(28)), cipher.final()]).toString("utf8");
    } catch {
      return null;
    }
  }

  async function googleToken(values) {
    const response = await fetchGoogle("https://oauth2.googleapis.com/token", {
      method: "POST",
      body: new URLSearchParams({ ...values, client_id: googleClientId, client_secret: googleClientSecret }),
      redirect: "error", signal: AbortSignal.timeout(10_000),
    });
    const result = await response.json();
    if (!response.ok) return { error: result.error === "invalid_grant" ? "invalid_grant" : "temporarily_unavailable" };
    if (typeof result.access_token !== "string" || !result.access_token ||
        !Number.isSafeInteger(result.expires_in) || result.expires_in <= 0) {
      return { error: "temporarily_unavailable" };
    }
    return {
      access_token: result.access_token,
      expires_in: result.expires_in,
      token_type: "Bearer",
      ...(typeof result.scope === "string" && { scope: result.scope }),
      ...(typeof result.refresh_token === "string" && result.refresh_token &&
        { refresh_token: result.refresh_token }),
    };
  }

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, async (req, res) => {
    try {
      for (const [id, attempt] of attempts) {
        if (attempt.expires <= now()) remove(id);
      }
      const url = new URL(req.url, origin);
      const { pathname, searchParams } = url;
      if (req.method === "GET" && pathname === "/health") return json(res, 200, { ok: true });

      if (req.method === "POST" && pathname === "/v1/google/attempts") {
        const secret = req.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
        const input = JSON.parse(await body(req));
        if (!secret || !valid(input?.challenge, opaque) || !Array.isArray(input.scopes) ||
            !input.scopes.includes("openid") || !input.scopes.every((scope) => scopes.has(scope))) {
          return json(res, 400, { error: "invalid_request" });
        }
        if (attempts.size >= maxAttempts) return json(res, 429, { error: "temporarily_unavailable" });
        const id = random();
        const state = random();
        const googleVerifier = random();
        attempts.set(id, {
          state, googleVerifier, owner: hash(secret), challenge: input.challenge,
          status: "pending", expires: now() + lifetime,
        });
        states.set(state, id);
        const authorization = new URL("https://accounts.google.com/o/oauth2/v2/auth");
        authorization.search = new URLSearchParams({
          client_id: googleClientId, response_type: "code", redirect_uri: redirectUri,
          state, scope: [...new Set(input.scopes)].join(" "),
          access_type: "offline", prompt: "select_account consent",
          code_challenge: hash(googleVerifier).toString("base64url"), code_challenge_method: "S256",
        }).toString();
        return json(res, 201, { id, authorization: authorization.href });
      }

      if (req.method === "GET" && pathname === "/oauth/google/callback") {
        const state = searchParams.get("state");
        const id = states.get(state);
        const attempt = attempts.get(id);
        if (!attempt || attempt.status !== "pending") return completion(res, 400);
        states.delete(state);
        attempt.status = "exchanging";
        const code = searchParams.get("code");
        if (!code || searchParams.has("error")) {
          attempt.status = "denied";
          return completion(res, 200);
        }
        try {
          const result = await googleToken({
            code, redirect_uri: redirectUri, code_verifier: attempt.googleVerifier, grant_type: "authorization_code",
          });
          if (result.error) throw new Error("Google exchange failed");
          if (result.refresh_token) result.refresh_token = seal(result.refresh_token, attempt.owner);
          attempt.result = result;
          attempt.status = "ready";
        } catch {
          attempt.status = "denied";
        }
        return completion(res, 200);
      }

      const statusPath = /^\/v1\/google\/attempts\/([A-Za-z0-9_-]{43})$/.exec(pathname);
      if (req.method === "GET" && statusPath) {
        const secret = req.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
        const attempt = attempts.get(statusPath[1]);
        if (!attempt || !secret || !equal(attempt.owner, hash(secret))) return json(res, 404, { error: "not_found" });
        return json(res, 200, { status: attempt.status === "exchanging" ? "pending" : attempt.status });
      }

      if (req.method === "POST" && pathname === "/v1/google/token") {
        const input = new URLSearchParams(await body(req));
        const secret = input.get("client_secret");
        if (input.get("client_id") !== client || !valid(secret, opaque)) return json(res, 401, { error: "invalid_client" });
        const owner = hash(secret);
        if (input.get("grant_type") === "authorization_code") {
          const id = input.get("code");
          const attempt = attempts.get(id);
          const proof = input.get("code_verifier");
          if (!attempt || attempt.status !== "ready" || !equal(attempt.owner, owner) ||
              !valid(proof, verifier) || !matches(hash(proof).toString("base64url"), attempt.challenge)) {
            return json(res, 400, { error: "invalid_grant" });
          }
          remove(id);
          return json(res, 200, attempt.result);
        }
        if (input.get("grant_type") === "refresh_token") {
          const token = unseal(input.get("refresh_token"), owner);
          if (!token) return json(res, 400, { error: "invalid_grant" });
          const result = await googleToken({ refresh_token: token, grant_type: "refresh_token" });
          if (result.error) return json(res, result.error === "invalid_grant" ? 400 : 503, result);
          if (result.refresh_token) result.refresh_token = seal(result.refresh_token, owner);
          return json(res, 200, result);
        }
        return json(res, 400, { error: "unsupported_grant_type" });
      }
      return json(res, 404, { error: "not_found" });
    } catch (error) {
      if (error instanceof SyntaxError || error.message === "request too large") {
        return json(res, 400, { error: "invalid_request" });
      }
      return json(res, 503, { error: "temporarily_unavailable" });
    }
  });
  // Drop unclaimed tokens even if no more traffic arrives after consent.
  const cleanup = setInterval(() => {
    for (const [id, attempt] of attempts) {
      if (attempt.expires <= now()) remove(id);
    }
  }, 30_000).unref();
  server.once("close", () => clearInterval(cleanup));
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createBroker({
    origin: process.env.INBOX_BROKER_PUBLIC_ORIGIN,
    googleClientId: process.env.GOOGLE_CLIENT_ID,
    googleClientSecret: process.env.GOOGLE_CLIENT_SECRET,
    key: Buffer.from(process.env.INBOX_BROKER_SEAL_KEY || "", "base64url"),
  });
  const user = process.env.INBOX_BROKER_DROP_USER;
  // Node loads the root-owned env file before this point. Serve as a regular user.
  if (user && process.getuid?.() === 0) {
    process.setgroups([]);
    process.setgid(user);
    process.setuid(user);
    if (process.getuid() === 0) throw new Error("Broker must leave root before listening");
  }
  server.listen(Number(process.env.PORT || 8080));
}
