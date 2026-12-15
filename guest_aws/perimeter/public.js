// El dominio público no transporta credenciales. El origen exige la firma de CloudFront.
function handler(event) {
  var req = event.request;
  var h = req.headers;
  var host = event.context.distributionDomainName;
  var now = Date.now() / 1000;
  if (
    !(now >= __START__ && now < __CLOSE__ - 20) ||
    !host || single(h, "host") !== host ||
    Object.keys(req.querystring).length || Object.keys(req.cookies).length ||
    h.authorization || h.cookie || h["x-preflight-trial"] ||
    h["x-amz-security-token"] || h["x-http-method-override"]
  ) return reject(403);
  if (req.uri === "/guest/audit") return audit(event);
  if (req.method !== "GET" && req.method !== "HEAD") return reject(403);
  if (req.uri === "/") req.uri = "/index.html";
  if (__FILES__.indexOf(req.uri) < 0) return reject(404);
  return req;
}
