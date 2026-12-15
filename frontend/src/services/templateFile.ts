import { inputError } from "./auditApi.ts";
import type { AuditRequest } from "../types/audit.ts";

export async function readTemplate(
  files: ArrayLike<File>,
): Promise<AuditRequest | string> {
  if (files.length !== 1) return "Elige un solo archivo por vez.";
  const file = files[0];
  if (!/\.(tf|ya?ml|json)$/i.test(file.name))
    return "Usa un archivo .tf, .yaml, .yml o .json.";
  if (file.size > 110000)
    return "El archivo supera el límite de 110.000 bytes.";
  let code: string;
  try {
    code = new TextDecoder("utf-8", { fatal: true })
      .decode(await file.arrayBuffer())
      .replace(/\r\n?/g, "\n");
  } catch {
    return "No se pudo leer el archivo. Comprueba que sea texto UTF-8.";
  }
  if (/[\u0000-\u0008\u000b-\u001f\u007f]/.test(code))
    return "El archivo contiene caracteres de control. Usa texto UTF-8.";
  const request: AuditRequest = {
    filename: file.name,
    code,
    iac_type: /\.tf$/i.test(file.name)
      ? "terraform"
      : code.includes("AWS::Serverless")
        ? "sam"
        : "cloudformation",
  };
  return inputError(request) || request;
}
