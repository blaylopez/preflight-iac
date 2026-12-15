// Solo para el ensayo. La huella se genera por ejecución. Nunca copiar la clave al origen.
import crypto from "crypto";

function handler(event) {
  var req = event.request;
  var h = req.headers;
  var proof = single(h, "x-preflight-trial");
  var end = Number("__CLOSE__");
  var now = Date.now() / 1000;
  if (
    !(now >= end - 1800 && now < end - 20) ||
    !/^[a-f0-9]{64}$/.test(proof) ||
    crypto.createHash("sha256").update(proof).digest("hex") !== "__PROOF__" ||
    single(h, "host") !== event.context.distributionDomainName ||
    Object.keys(req.querystring).length ||
    Object.keys(req.cookies).length ||
    h.authorization || h.cookie
  ) return reject(403);
  delete h["x-preflight-trial"];
  if (req.uri === "/guest/audit") return audit(event);
  if (req.method !== "GET" || !/^\/(?:index\.html|plane\.svg|assets\/[\w.-]+\.(?:js|css|woff2?))?$/.test(req.uri))
    return reject(403);
  if (req.uri === "/") req.uri = "/index.html";
  return req;
}
