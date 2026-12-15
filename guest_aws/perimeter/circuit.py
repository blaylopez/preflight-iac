"""Corte de admisión. El manejador fija la concurrencia en cero y no tiene ruta de reactivación."""

import os
import time

import boto3
from botocore.config import Config


def handler(event, context):
    scheduled = event == {"action": "expire"} and time.time() >= int(os.environ.get("END_EPOCH", "9999999999"))
    if not scheduled and (
        event.get("source") != "aws.cloudwatch"
        or event.get("alarmArn") != os.environ["ALARM_ARN"]
        or event.get("alarmData", {}).get("state", {}).get("value") != "ALARM"
    ):
        return False
    client = boto3.client(
        "lambda", config=Config(connect_timeout=1, read_timeout=2, retries={"total_max_attempts": 2})
    )
    client.put_function_concurrency(
        FunctionName=os.environ["ADMISSION_ARN"],
        ReservedConcurrentExecutions=0,
    )
    return True
