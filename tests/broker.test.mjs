// Copyright 2026 Infranet Technologies, PBC
// Author: Ashish Thakwani
// SPDX-License-Identifier: BUSL-1.1

import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import { createBroker } from "../server.mjs";

const origin = "https://auth.stackhub.cloud";
const callback = origin + "/oauth/google/callback";
const random = () => randomBytes(32).toString("base64url");
const challenge = (proof) => createHash("sha256").update(proof).digest("base64url");

async function fixture(t, key = randomBytes(32), now = Date.now) {
  const requests = [];
  const server = createBroker({
    origin, now, key, googleClientId: "test-web-id", googleClientSecret: "test-web-secret",
    async fetchGoogle(url, { body }) {
      assert.equal(url, "https://oauth2.googleapis.com/token");
      assert.equal(body.get("client_secret"), "test-web-secret");
      requests.push(body);
      return Response.json(body.get("grant_type") === "refresh_token"
        ? { access_token: "new-access", expires_in: 3600 }
        : { access_token: "first-access", refresh_token: "google-refresh", expires_in: 3600 });
    },
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { requests, call: (path, init) => fetch("http://127.0.0.1:" + server.address().port + path, init) };
}

function attempt({ call }, owner, proof, scopes = ["openid", "email"]) {
  return call("/v1/google/attempts", {
    method: "POST",
    headers: { Authorization: "Bearer " + owner, "Content-Type": "application/json" },
    body: JSON.stringify({ challenge: challenge(proof), scopes }),
  });
}

function token({ call }, owner, params) {
  return call("/v1/google/token", {
    method: "POST",
    body: new URLSearchParams({ client_id: "microstacks-inbox", client_secret: owner, ...params }),
  });
}

test("callback and refresh remain bound to the authorizing Inbox", async (t) => {
  const key = randomBytes(32);
  const broker = await fixture(t, key);
  const owner = random();
  const proof = random();
  const start = await attempt(broker, owner, proof);
  assert.equal(start.status, 201);
  const { id, authorization } = await start.json();
  const google = new URL(authorization);
  assert.equal(google.searchParams.get("redirect_uri"), callback);
  const route = "/oauth/google/callback?code=google-code&state=" + google.searchParams.get("state");
  const completed = await broker.call(route);
  assert.equal(completed.status, 200);
  assert.equal(completed.headers.get("location"), null);
  assert.doesNotMatch(await completed.text(), /first-access|google-refresh/);
  assert.equal((await broker.call(route)).status, 400);
  assert.equal(challenge(broker.requests[0].get("code_verifier")), google.searchParams.get("code_challenge"));
  const redeem = { grant_type: "authorization_code", code: id, code_verifier: proof };
  assert.equal((await token(broker, random(), redeem)).status, 400);
  assert.equal((await token(broker, owner, { ...redeem, code_verifier: random() })).status, 400);
  const issued = await (await token(broker, owner, redeem)).json();
  assert.equal(issued.access_token, "first-access");
  assert.match(issued.refresh_token, /^ib1\./);
  assert.equal((await token(broker, owner, redeem)).status, 400);
  const restarted = await fixture(t, key);
  const refresh = { grant_type: "refresh_token", refresh_token: issued.refresh_token };
  assert.equal((await token(restarted, random(), refresh)).status, 400);
  assert.equal((await (await token(restarted, owner, refresh)).json()).access_token, "new-access");
  assert.equal(restarted.requests[0].get("refresh_token"), "google-refresh");
});

test("invalid scopes and stale consent are rejected without calling Google", async (t) => {
  let clock = 0;
  const broker = await fixture(t, randomBytes(32), () => clock);
  const owner = random();
  assert.equal((await attempt(broker, owner, random(), ["openid", "https://mail.google.com/"])).status, 400);
  const { authorization } = await (await attempt(broker, owner, random())).json();
  clock += 5 * 60 * 1000;
  const state = new URL(authorization).searchParams.get("state");
  assert.equal((await broker.call("/oauth/google/callback?code=late&state=" + state)).status, 400);
  assert.equal(broker.requests.length, 0);
});
