import assert from "node:assert/strict";
import { test } from "node:test";
import { readTemplate } from "../src/services/templateFile.ts";

const file = (content, name = "demo.yaml") =>
  new File([content], name, { type: "application/octet-stream" });

test("el contenido y la extensión determinan el lenguaje, sin depender del MIME", async () => {
  const code = "Transform: AWS::Serverless-2016-10-31\nResources: {}\n";
  assert.deepEqual(
    await readTemplate([
      file("\uFEFF" + code.replaceAll("\n", "\r\n"), "demo.YML"),
    ]),
    {
      code,
      iac_type: "sam",
      filename: "demo.YML",
    },
  );
  assert.equal(
    (await readTemplate([file("{}", "demo.json")])).iac_type,
    "cloudformation",
  );
  assert.equal(
    (await readTemplate([file("# AWS::Serverless", "main.TF")])).iac_type,
    "terraform",
  );
});

test("rechaza antes de leer lotes, extensiones y bytes excesivos", async () => {
  let reads = 0;
  const stub = {
    name: "main.tf",
    size: 110001,
    arrayBuffer() {
      reads++;
    },
  };
  for (const files of [
    [],
    [stub, stub],
    [stub],
    [{ ...stub, name: "a.tf.exe", size: 8 }],
  ]) {
    assert.equal(typeof (await readTemplate(files)), "string");
  }
  assert.equal(reads, 0);
});

test("aplica los mismos límites de caracteres, nombres y privacidad que al auditar", async () => {
  const code = "🛫".repeat(25000);
  assert.equal((await readTemplate([file(code)])).code, code);
  for (const invalid of [
    file(code + "x"),
    file(" \n"),
    file("{}", "../main.json"),
    file("Bearer " + "fixture"),
    file("\0"),
    file(new Uint8Array([0xff])),
  ]) {
    const error = await readTemplate([invalid]);
    assert.equal(typeof error, "string");
    assert.doesNotMatch(error, /fixture|main\.json/);
  }
});
