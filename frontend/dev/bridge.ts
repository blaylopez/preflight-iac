import { spawn } from "node:child_process";
import { resolve } from "node:path";
import type { Plugin } from "vite";

// El analizador local no necesita el perfil, tokens ni variables de arranque del desarrollador.
export function localEnvironment(source: NodeJS.ProcessEnv) {
  const keep = new Set([
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "AWS_REGION",
  ]);
  return {
    ...Object.fromEntries(
      Object.entries(source).filter(([key]) => keep.has(key.toUpperCase())),
    ),
    AWS_EC2_METADATA_DISABLED: "true",
    ENABLE_BEDROCK: "false",
  };
}

// La API de desarrollo solo admite el POST del mismo origen hacia un destino fijo.
export function auditBridge(stack: string, python?: string): Plugin {
  const pending = new Set<string>();
  return {
    name: "local-preflight",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/api", async (req, res, next) => {
        const history = req.url === "/audits";
        if (!history && req.url !== "/audit") return next();
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Cache-Control", "no-store");
        const fail = (status: number, error: string) => {
          res.statusCode = status;
          res.end(JSON.stringify({ error }));
        };
        const host = req.headers.host;
        if (
          (history ? !stack || req.method !== "GET" : req.method !== "POST") ||
          !/^127\.0\.0\.1:\d+$/.test(host || "") ||
          (history
            ? req.headers["sec-fetch-site"] !== "same-origin" ||
              (req.headers.origin !== undefined &&
                req.headers.origin !== "http://" + host)
            : req.headers.origin !== "http://" + host) ||
          req.headers["x-preflight"] !== (history ? "history" : "audit") ||
          (!history && req.headers["content-type"] !== "application/json")
        )
          return fail(403, "Solicitud no permitida.");
        const action = history ? "history" : "audit";
        if (pending.has(action))
          return fail(429, "Hay otra solicitud en curso.");
        pending.add(action);
        try {
          const chunks: Buffer[] = [];
          let size = 0;
          for await (const chunk of req) {
            size += chunk.length;
            if (size > 160000) return fail(413, "Archivo demasiado grande.");
            chunks.push(chunk);
          }
          const cmd =
            python ||
            resolve(
              "../.venv",
              process.platform === "win32"
                ? "Scripts/python.exe"
                : "bin/python",
            );
          const child = spawn(
            cmd,
            ["-I", "-B", "-X", "utf8", resolve("dev/audit.py"), stack, action],
            {
              env: stack ? process.env : localEnvironment(process.env),
              windowsHide: true,
              timeout: 37000,
              stdio: ["pipe", "pipe", "ignore"],
            },
          );
          const output = await new Promise<string>((ok, bad) => {
            let text = "";
            child.stdout.setEncoding("utf8");
            child.stdout.on("data", (s) => (text += s));
            child.on("error", bad);
            child.stdin.on("error", bad);
            child.on("close", (code) =>
              code === 0 ? ok(text) : bad(new Error("bridge")),
            );
            child.stdin.end(Buffer.concat(chunks));
          });
          const { status, body } = JSON.parse(output);
          res.statusCode = status;
          res.end(JSON.stringify(body));
        } catch {
          fail(
            502,
            "No se pudo iniciar el análisis. Verifica el entorno Python y la configuración local.",
          );
        } finally {
          pending.delete(action);
        }
      });
    },
  };
}
