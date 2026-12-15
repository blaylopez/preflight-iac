// El servidor y las dos suites comparten proceso para cerrarlo también al fallar.
import { createServer } from "vite";

if (process.argv.length !== 3 || process.argv[2] !== "--local")
  throw Error("Se requiere --local");
process.env.PREFLIGHT_ISOLATED = "1";
delete process.env.PREFLIGHT_STACK;
const server = await createServer({ server: { hmr: false } });
try {
  await server.listen();
  await import("../../tests/browser/release.mjs");
  if (!process.exitCode) {
    await import("../../tests/browser/accessibility.mjs");
    console.log("PREFLIGHT_BROWSER_OK");
  }
} finally {
  await server.close();
}
