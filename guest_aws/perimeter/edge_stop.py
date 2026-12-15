"""Solo deshabilita la distribución efímera exacta. No reactiva al volver a OK."""

import os

import boto3
from botocore.config import Config


def handler(event, context):
    if (
        event.get("source") != "aws.cloudwatch"
        or event.get("alarmArn") != os.environ["ALARM_ARN"]
        or event.get("alarmData", {}).get("state", {}).get("value") != "ALARM"
    ):
        return False
    cdn = boto3.client(
        "cloudfront", config=Config(connect_timeout=2, read_timeout=5, retries={"total_max_attempts": 1})
    )
    identifier = os.environ["EDGE"]
    state = cdn.get_distribution(Id=identifier)
    dist = state["Distribution"]
    config = dist["DistributionConfig"]
    if dist["ARN"] != os.environ["EDGE_ARN"] or config["Comment"] != os.environ["STACK"]:
        return False
    if config["Enabled"] is True:
        cdn.update_distribution(
            Id=identifier, IfMatch=state["ETag"], DistributionConfig={**config, "Enabled": False}
        )
    return True
