"""La identidad de web solo autoriza las rutas web y se separa de IAM."""

import unittest
from unittest.mock import patch

from api_trigger import app as api
from privacy import MASK, check_values, redact


ID_TOKEN_TYPE = "id"  # noqa: S105 — tipo de JWT que se rechaza, no una credencial.


def web_event(**changes):
    claims = {"token_use": "access", "sub": "sample", "iss": "issuer", **changes}
    return {"routeKey": "POST /web/audit", "requestContext": {"authorizer": {"jwt": {"claims": claims}}}}


class WebTests(unittest.TestCase):
    def test_reject_missing_or_wrong_identity(self):
        for event in [
            {"routeKey": "POST /web/audit", "headers": {"Authorization": "Bearer fake"}},
            web_event(token_use=ID_TOKEN_TYPE),
            web_event(sub=""),
            web_event(iss=None),
            {**web_event(), "routeKey": "POST /audit"},
            {**web_event(), "routeKey": "GET /audits"},
            {
                "routeKey": "POST /web/audit",
                "requestContext": {"authorizer": {"iam": {"userArn": "arn", "userId": "id"}}},
            },
        ]:
            self.assertEqual(api.lambda_handler(event, None)["statusCode"], 403)

    def test_redact_tokens_but_keep_literal_units(self):
        for key in ("GenerateSecret", "AccessToken", "RefreshToken", "IdToken"):
            self.assertIn(MASK, redact(f"{key}: FAKE_VALUE"))
            with self.assertRaises(ValueError):
                check_values({key: "FAKE_VALUE"})
        self.assertEqual(redact("AccessToken: minutes"), "AccessToken: minutes")
        self.assertIn(MASK, redact("AccessToken: minutes-FAKE_VALUE"))

    @patch("api_trigger.app.history.recent", return_value={"audits": [], "count": 0})
    def test_web_history_uses_only_authenticated_owner(self, recent):
        read = {**web_event(), "routeKey": "GET /web/audits", "queryStringParameters": {"owner": "foreign"}}
        self.assertEqual(api.lambda_handler(read, None)["statusCode"], 200)
        recent.assert_called_once_with(api._owner(web_event()))
        for event in (web_event(token_use=ID_TOKEN_TYPE), web_event(sub=None), {}):
            self.assertEqual(
                api.lambda_handler({**event, "routeKey": "GET /web/audits"}, None)["statusCode"], 403
            )
        self.assertEqual(recent.call_count, 1)

    def test_isolate_web_sessions(self):
        owner = api._owner(web_event())
        self.assertEqual(len(owner), 64)
        for event in (web_event(sub="other"), web_event(iss="other")):
            self.assertNotEqual(api._owner(event), owner)
        self.assertEqual(api.lambda_handler(web_event(), None)["statusCode"], 400)
