import assert from "node:assert/strict";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

test("acceso de ensayo obligatorio en la web y el análisis, sin reenviar la clave", () => {
  const read = (file) =>
    readFileSync(new URL("../../guest_aws/perimeter/" + file, import.meta.url), "utf8");
  const proof = crypto.randomBytes(32).toString("hex");
  const hash = crypto.createHash("sha256").update(proof).digest("hex");
  const code =
    read("restricted.js").replace('import crypto from "crypto";', "").replace("__PROOF__", hash) +
    "\n" + read("viewer.js").replace("function handler(", "function audit(");
  const host = "fixture.cloudfront.net";
  function call(uri, token, end = 1010) {
    const handler = vm.runInNewContext(
      code.replace("__CLOSE__", String(end)).replace("__END_EPOCH__", String(end)) + "\nhandler",
      { crypto, Date: { now: () => 900000 } },
      { timeout: 500 },
    );
    return handler({
      context: { distributionId: "EXAMPLE", distributionDomainName: host },
      viewer: { ip: "192.0.2.1" },
      request: {
        uri,
        method: uri === "/guest/audit" ? "POST" : "GET",
        querystring: {},
        cookies: {},
        headers: {
          host: { value: host },
          origin: { value: "https://" + host },
          "sec-fetch-site": { value: "same-origin" },
          "x-preflight": { value: "audit" },
          "x-amz-content-sha256": { value: "0".repeat(64) },
          "content-type": { value: "application/json" },
          "content-length": { value: "2" },
          "x-preflight-trial": { value: token },
        },
      },
    });
  }
  for (const uri of ["/", "/assets/demo.js", "/guest/audit"]) {
    for (const token of ["", hash, proof + "0"]) {
      assert.equal(call(uri, token).statusCode, 403);
    }
    assert.equal(call(uri, proof, 920).statusCode, 403);
    const req = call(uri, proof);
    assert.equal(req.uri, uri === "/" ? "/index.html" : uri);
    assert.equal(req.headers["x-preflight-trial"], undefined);
  }
  assert.equal(call("/web/audits", proof).statusCode, 403);
});
