import { test } from "node:test";
import assert from "node:assert/strict";
import { webConfig, signIn } from "../src/services/web.ts";
import { runAudit } from "../src/services/auditApi.ts";
const env = {
  PREFLIGHT_API_ENDPOINT:
    "https://abc.execute-api.us-east-1.amazonaws.com/prod",
  PREFLIGHT_WEB_CLIENT: "abc",
  PREFLIGHT_REPORTS_BUCKET: "preflight-iac-test-reportsbucket-example",
};
const config = webConfig(env);
test("solo compila destinos completos de AWS", () => {
  assert.equal(webConfig({}), null);
  assert.equal(config.identity, "https://cognito-idp.us-east-1.amazonaws.com");
  for (const api of [
    "",
    env.PREFLIGHT_API_ENDPOINT + ".invalid",
    env.PREFLIGHT_API_ENDPOINT.replace("https", "http"),
    "https://localhost/prod",
  ])
    assert.throws(() => webConfig({ ...env, PREFLIGHT_API_ENDPOINT: api }));
});
test("sesión efímera y sin redirecciones ni cookies", async (t) => {
  const mock = t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    if (url === config.identity)
      return Response.json({
        AuthenticationResult: {
          AccessToken: "opaque",
          ExpiresIn: 600,
          RefreshToken: "discard",
        },
      });
    assert.equal(url, config.api + "/web/audit");
    assert.equal(init.headers.Authorization, "Bearer opaque");
    assert.ok(!init.body.includes("opaque"));
    return Response.json({ error: "rechazado" }, { status: 401 });
  });
  const session = await signIn(config, "example", "fixture");
  assert.equal(session.token, "opaque");
  assert.ok(!JSON.stringify(session).includes("discard"));
  const request = {
    filename: "stack.yaml",
    iac_type: "sam",
    code: "Resources: {}",
  };
  await assert.rejects(runAudit(request, session), /rechazado/);
  await assert.rejects(runAudit({}, { ...session, expires: 0 }), /caducado/);
  assert.equal(mock.mock.callCount(), 2);
});
test("rechaza un desafío de Cognito sin entregar datos del servicio", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ ChallengeName: "NEW_PASSWORD_REQUIRED" }),
  );
  await assert.rejects(signIn(config, "example", "fixture"));
});
