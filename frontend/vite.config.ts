import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { webConfig } from "./src/services/web";
import { auditBridge } from "./dev/bridge";

export default defineConfig(({ mode, command }) => {
  const isolated = process.env.PREFLIGHT_ISOLATED === "1";
  const env = isolated
    ? process.env
    : loadEnv(mode, process.cwd(), "PREFLIGHT_");
  const web = command === "build" ? webConfig(env) : null;
  const guest = mode === "guest";
  if (guest && (command !== "build" || !isolated || web || env.PREFLIGHT_STACK))
    throw Error("La demo requiere un build aislado sin configuración AWS.");
  const samples = [
    "samples/01-vulnerable-vpc.tf",
    "samples/02-expensive-sam.yaml",
    "template.yaml",
  ].map((file) =>
    readFileSync(resolve("..", file), "utf8").replaceAll("\r\n", "\n"),
  );
  const stack = isolated ? "" : env.PREFLIGHT_STACK || "";
  if (stack && !/^preflight-iac-[a-z0-9-]{1,90}$/.test(stack))
    throw Error("Nombre de stack de PreFlight inválido.");
  return {
    envDir: isolated ? false : process.cwd(),
    plugins: [
      {
        name: "restrict-web-connections",
        apply: "build",
        transformIndexHtml() {
          const sources = guest
            ? "'self'"
            : web
              ? new URL(web.api).origin + " " + web.identity
              : "'none'";
          return [
            ...(guest
              ? [
                  {
                    tag: "meta",
                    attrs: { name: "preflight-mode", content: "guest" },
                  },
                ]
              : []),
            {
              tag: "meta",
              injectTo: "head-prepend",
              attrs: {
                "http-equiv": "Content-Security-Policy",
                content: "connect-src " + sources + "; form-action 'none'",
              },
            },
          ];
        },
      },
      react(),
      tailwindcss(),
      auditBridge(stack, env.PREFLIGHT_PYTHON),
    ],
    define: {
      __WEB__: JSON.stringify(web),
      __SAMPLES__: JSON.stringify(samples),
      __MODE__: JSON.stringify(
        guest
          ? "guest"
          : command === "build"
            ? "hosted"
            : stack
              ? "aws"
              : "local",
      ),
    },
    build: {
      outDir: guest ? "dist-guest" : "dist",
      rollupOptions: {
        output: {
          manualChunks(id) {
            if (
              id.includes("node_modules/@codemirror/") ||
              id.includes("node_modules/@lezer/")
            )
              return "editor";
          },
        },
      },
    },
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
      cors: false,
      fs: { strict: true, allow: [process.cwd()] },
    },
    preview: { host: "127.0.0.1", cors: false },
  };
});
