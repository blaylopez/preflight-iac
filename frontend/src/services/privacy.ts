// Primera barrera antes de fetch. El servidor vuelve a comprobar la entrada.
const blocked = [
  /-----BEGIN [\w ]*PRIVATE KEY-----/i,
  /\bBearer[ \t]+[a-z0-9._~+/-]+/i,
  /\bAuthorization["']?[ \t]*[:=][ \t]*["']?Basic[ \t]+[a-z0-9+/]+/i,
  /\beyJ[\w-]+\.[\w-]+\.[\w-]+/i,
  /\bX-Amz-Signature(?:=|%3d)/i,
  /:\/\/[^\s/:@?#"']+:[^\s/@?#"']+@/,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/i,
];
export const privacyError =
  "Posible credencial en el archivo o su nombre. Retírala antes de auditar.";
export const containsCredential = (value: string) =>
  blocked.some((rule) => rule.test(value));

const assignment =
  /(?<![\w.-])(["']?([\w.-]{0,120}(?:password|passwd|secret(?:_?access)?_?key|api_?key|access_?key(?:_?id)?|secret(?:string)?|token|private_?key|client_?secret))["']?[ \t]*[:=][ \t]*)("(?:[^"\\\r\n]|\\.)*"|'(?:[^'\r\n]|'')*'|[^\s,}\]#]+)/gi;
const reference =
  /^(?:!Ref|(?:var|local)\.[\w-]+|\$\{(?:var|local)\.[\w-]+\})$/;

export function maskAssignments(code: string) {
  return code.replace(
    assignment,
    (match, prefix: string, name: string, value: string, offset: number) => {
      if (
        /^(manage_master_user_password|ManageMasterUserPassword|NoPassword)$/i.test(
          name,
        )
      )
        return match;
      const quoted = /^["']/.test(value);
      const literal = quoted ? value.slice(1, -1) : value;
      if (quoted && (value.length < 2 || value.at(-1) !== value[0]))
        throw Error(privacyError);
      if (
        reference.test(literal) ||
        (name === "GenerateSecret" && /^(true|false)$/i.test(literal)) ||
        (/^(AccessToken|RefreshToken|IdToken)$/.test(name) &&
          /^(seconds|minutes|hours|days)$/.test(literal))
      )
        return match;
      // No enviar partes de secretos multilínea, expresiones ni valores ambiguos.
      const tail = code.slice(offset + match.length);
      if (
        (!quoted && (/^[|>!{\[<]/.test(value) || tail.startsWith("#"))) ||
        !/^[ \t]*(?:$|[\r\n,#}\]]|\/\/)/.test(tail)
      )
        throw Error(privacyError);
      return prefix + '"PREFLIGHT_REDACTED"';
    },
  );
}
