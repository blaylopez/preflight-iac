"""Solo deshabilita la distribución efímera exacta. No reactiva al volver a OK."""

import os
import time

import boto3
from botocore.config import Config


def handler(event, context):
    scheduled = event == {"action": "expire"} and time.time() >= int(os.environ.get("END_EPOCH", "9999999999"))
    if not scheduled and (
        event.get("source") != "aws.cloudwatch"
        or not event.get("alarmArn")
        or event.get("alarmArn") not in (os.environ["ALARM_ARN"], os.environ.get("DAILY_ARN"))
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
