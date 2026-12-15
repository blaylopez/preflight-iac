import { readJson } from "./response.ts";

export type WebConfig = {
  api: string;
  identity: string;
  client: string;
  bucket: string;
};
export type Session = { config: WebConfig; token: string; expires: number };

export function webConfig(
  env: Record<string, string | undefined>,
): WebConfig | null {
  const {
    PREFLIGHT_API_ENDPOINT: api,
    PREFLIGHT_WEB_CLIENT: client,
    PREFLIGHT_REPORTS_BUCKET: bucket,
  } = env;
  if (!api && !client && !bucket) return null;
  const region = api?.match(
    /^https:\/\/[a-z0-9]+\.execute-api\.([a-z]{2}-[a-z]+-\d+)\.amazonaws\.com\/prod$/,
  )?.[1];
  if (
    !api ||
    !region ||
    !client ||
    !/^[a-z0-9]{1,128}$/.test(client) ||
    !bucket ||
    !/^preflight-iac-[a-z0-9-]+-reportsbucket-[a-z0-9]+$/.test(bucket)
  )
    throw Error("Configuración web incompleta o inválida.");
  return {
    api,
    client,
    bucket,
    identity: "https://cognito-idp." + region + ".amazonaws.com",
  };
}

export async function signIn(
  config: WebConfig,
  username: string,
  password: string,
): Promise<Session> {
  const response = await fetch(config.identity, {
    method: "POST",
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    signal: AbortSignal.timeout(12000),
    headers: {
      "Content-Type": "application/x-amz-json-1.1",
      "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth",
    },
    body: JSON.stringify({
      ClientId: config.client,
      AuthFlow: "USER_PASSWORD_AUTH",
      AuthParameters: { USERNAME: username, PASSWORD: password },
    }),
  });
  if (!response.ok) throw Error();
  const result = (await readJson(response, 32768, true)).AuthenticationResult;
  if (
    !result ||
    typeof result.AccessToken !== "string" ||
    !result.AccessToken ||
    result.AccessToken.length > 16384 ||
    /\s/.test(result.AccessToken) ||
    !Number.isInteger(result.ExpiresIn) ||
    result.ExpiresIn <= 0 ||
    result.ExpiresIn > 600
  )
    throw Error();
  return {
    config,
    token: result.AccessToken,
    expires: Date.now() + result.ExpiresIn * 1000,
  };
}
