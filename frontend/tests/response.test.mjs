import { test } from "node:test";
import assert from "node:assert/strict";
import { readJson, boundedText } from "../src/services/response.ts";
import { runAudit } from "../src/services/auditApi.ts";
import { signIn } from "../src/services/web.ts";

const headers = { "content-type": "application/json; charset=utf-8" };

test("limita el cuerpo por bytes reales y admite UTF-8 fragmentado", async () => {
  const bytes = new TextEncoder().encode('"á"');
  function fragment() {
    return new Response(
      new ReadableStream({
        start(c) {
          c.enqueue(bytes.slice(0, 2));
          c.enqueue(bytes.slice(2));
          c.close();
        },
      }),
      { headers },
    );
  }
  assert.equal(await readJson(fragment(), 4), "á");
  await assert.rejects(readJson(fragment(), 3), /inválida/);
  for (const response of [
    new Response("{}", { headers: { ...headers, "content-length": "100" } }),
    new Response("{}", { headers: { "content-type": "application/jsonx" } }),
    new Response(new Uint8Array([255]), { headers }),
    new Response("{", { headers }),
  ])
    await assert.rejects(readJson(response, 10), /inválida/);
  assert.ok(boundedText("🛫", 2));
  assert.equal(boundedText("\ud800", 2), false);
});

test("los errores de auditoría no propagan contenido recibido", async (t) => {
  const request = {
    filename: "demo.tf",
    iac_type: "terraform",
    code: "sample",
  };
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: "PRIVATE_DETAIL" }, { status: 500 }),
  );
  await assert.rejects(
    runAudit(request),
    (e) => e.message === "No se pudo completar el análisis.",
  );
});

test("la sesión respeta el límite de diez minutos del cliente de pruebas", async (t) => {
  let expires = 601;
  t.mock.method(globalThis, "fetch", async () =>
    Response.json(
      { AuthenticationResult: { AccessToken: "fixture", ExpiresIn: expires } },
      { headers: { "content-type": "application/x-amz-json-1.1" } },
    ),
  );
  const config = { identity: "https://example.invalid" };
  await assert.rejects(signIn(config, "demo", "fixture"));
  expires = 600;
  assert.equal((await signIn(config, "demo", "fixture")).token, "fixture");
});
