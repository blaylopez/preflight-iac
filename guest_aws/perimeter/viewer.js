// CloudFront Functions, viewer-request. Sin sustituir el vencimiento se deniega todo.
function single(headers, key) {
  var field = headers[key];
  return field && !field.multiValue ? field.value : "";
}

function reject(status) {
  return {
    statusCode: status,
    headers: {
      "cache-control": { value: "no-store" },
      "content-type": { value: "application/json" },
      "x-content-type-options": { value: "nosniff" },
    },
    body: "{}",
  };
}

function handler(event) {
  var end = Number("__END_EPOCH__");
  var now = Date.now() / 1000;
  if (!(now >= end - 1800 && now < end - 20)) return reject(403);
  var req = event.request;
  var h = req.headers;
  var host = event.context.distributionDomainName;
  if (req.uri !== "/guest/audit" || req.method !== "POST") return reject(404);
  if (
    !host ||
    !event.context.distributionId ||
    !event.viewer.ip ||
    single(h, "host") !== host ||
    single(h, "origin") !== "https://" + host ||
    single(h, "sec-fetch-site") !== "same-origin" ||
    single(h, "content-type") !== "application/json" ||
    single(h, "x-preflight") !== "audit" ||
    !/^[a-f0-9]{64}$/.test(single(h, "x-amz-content-sha256")) ||
    Object.keys(req.querystring).length ||
    Object.keys(req.cookies).length ||
    h.authorization ||
    h.cookie ||
    h["content-encoding"] ||
    h["x-amz-security-token"] ||
    h["x-preflight-digest"] ||
    h["x-preflight-viewer"] ||
    h["x-preflight-distribution"]
  )
    return reject(403);
  var length = single(h, "content-length");
  if (!/^[1-9][0-9]{0,8}$/.test(length)) return reject(400);
  if (Number(length) > 131072) return reject(413);
  // El origen solo recibirá estas cabeceras internas desde la distribución firmante.
  h["x-preflight-digest"] = { value: single(h, "x-amz-content-sha256") };
  h["x-preflight-viewer"] = { value: event.viewer.ip };
  h["x-preflight-distribution"] = { value: event.context.distributionId };
  return req;
}
