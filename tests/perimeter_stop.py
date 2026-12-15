"""Plan de cierre sin SDK. Recibe inventarios y calcula solo el próximo paso verificable."""

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from security_policy import require, unique_mapping


@dataclass(frozen=True)
class GuestOrigin:
    """Valores fijados por el operador desde el inventario del stack, nunca desde el visitante."""

    distribution_arn: str
    function_arn: str
    control_id: str
    url: str


def verify_link(origin, snapshot):
    target = re.fullmatch(
        r"arn:aws:cloudfront::([0-9]{12}):distribution/([A-Z0-9]+)", origin.distribution_arn
    )
    require(target is not None, "Distribución inesperada")
    account, identifier = target.groups()
    require(
        re.fullmatch(
            rf"arn:aws:lambda:us-east-1:{account}:function:preflight-iac-guest-[a-z0-9-]+-Admission-[A-Za-z0-9]+",
            origin.function_arn,
        ),
        "Función ajena",
    )
    require(
        re.fullmatch(r"https://[a-z0-9]+\.lambda-url\.us-east-1\.on\.aws/", origin.url), "Dominio inesperado"
    )
    dist = snapshot["Distribution"]
    require(
        dist["ARN"] == origin.distribution_arn and dist["Id"] == identifier and snapshot["ETag"],
        "Identidad o versión de distribución",
    )
    config = dist["DistributionConfig"]
    hosts = [x for x in config["Origins"]["Items"] if x["DomainName"] == urlsplit(origin.url).hostname]
    require(
        len(hosts) == 1 and origin.control_id and hosts[0]["OriginAccessControlId"] == origin.control_id,
        "Origen no vinculado",
    )
    require(
        any(
            b["PathPattern"] in ("/guest/audit", "guest/audit") and b["TargetOriginId"] == hosts[0]["Id"]
            for b in config["CacheBehaviors"]["Items"]
        ),
        "Ruta de invitados ausente",
    )
    return dist


def grants(origin, snapshot):
    """Solo los permisos exclusivos del servicio. No retirar declaraciones de terceros."""
    if snapshot is None:
        return {}
    doc = json.loads(snapshot["Policy"], object_pairs_hook=unique_mapping)
    require(snapshot["RevisionId"] and isinstance(doc["Statement"], list), "Falta revisión IAM")
    expected = {
        "lambda:InvokeFunctionUrl": {"StringEquals": {"lambda:FunctionUrlAuthType": "AWS_IAM"}},
        "lambda:InvokeFunction": {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}},
    }
    result = {}
    for st in doc["Statement"]:
        action = st["Action"]
        sid = st["Sid"]
        require(
            isinstance(action, str)
            and action in expected
            and action not in result
            and isinstance(sid, str)
            and re.fullmatch("[A-Za-z0-9_-]+", sid)
            and sid not in result.values()
            and st
            == {
                "Sid": sid,
                "Effect": "Allow",
                "Principal": {"Service": "cloudfront.amazonaws.com"},
                "Action": action,
                "Resource": origin.function_arn,
                "Condition": {"ArnLike": {"AWS:SourceArn": origin.distribution_arn}, **expected[action]},
            },
            "Revisar política de acceso al origen",
        )
        result[action] = sid
    return result


def next_step(origin, *, distribution, url, policy, concurrency):
    """Sin ejecución. Volver a leer el estado tras cada cambio, también si hubo un timeout."""
    dist = verify_link(origin, distribution)
    if url is not None:
        require(
            url["AuthType"] == "AWS_IAM"
            and url["FunctionArn"] == origin.function_arn
            and url["FunctionUrl"] == origin.url,
            "URL inesperada",
        )
    rights = grants(origin, policy)
    require(concurrency is None or type(concurrency) is int and concurrency >= 0, "Concurrencia inesperada")
    if concurrency != 0:
        return "put_function_concurrency", {
            "FunctionName": origin.function_arn,
            "ReservedConcurrentExecutions": 0,
        }
    config = dist["DistributionConfig"]
    if config["Enabled"] is True:
        return "update_distribution", {
            "Id": dist["Id"],
            "IfMatch": distribution["ETag"],
            "DistributionConfig": {**config, "Enabled": False},
        }
    require(config["Enabled"] is False, "Estado ambiguo de distribución")
    for action in ("lambda:InvokeFunctionUrl", "lambda:InvokeFunction"):
        if action in rights:
            return "remove_permission", {
                "FunctionName": origin.function_arn,
                "StatementId": rights[action],
                "RevisionId": policy["RevisionId"],
            }
    if url is not None:
        return "delete_function_url_config", {"FunctionName": origin.function_arn}
    if dist["Status"] != "Deployed":
        return "wait_for_propagation", {}
    return "verify_inaccessible", {}
