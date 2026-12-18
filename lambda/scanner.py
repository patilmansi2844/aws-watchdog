import datetime as dt
import os
import time

import boto3
from botocore.exceptions import ClientError

TABLE_NAME = os.environ["TABLE_NAME"]
TOPIC_ARN = os.environ["TOPIC_ARN"]
CPU_THRESHOLD = float(os.environ.get("CPU_THRESHOLD", "5"))
KEY_MAX_AGE_DAYS = int(os.environ.get("KEY_MAX_AGE_DAYS", "90"))

ec2 = boto3.client("ec2")
cloudwatch = boto3.client("cloudwatch")
s3 = boto3.client("s3")
iam = boto3.client("iam")
sns = boto3.client("sns")
table = boto3.resource("dynamodb").Table(TABLE_NAME)


def finding(check, resource, severity, detail):
    return {"check": check, "resource": resource, "severity": severity, "detail": detail}


def find_idle_ec2():
    """Running instances whose average CPU over the last 24h is below the threshold."""
    results = []
    now = dt.datetime.now(dt.timezone.utc)
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                instance_id = inst["InstanceId"]
                stats = cloudwatch.get_metric_statistics(
                    Namespace="AWS/EC2",
                    MetricName="CPUUtilization",
                    Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
                    StartTime=now - dt.timedelta(days=1),
                    EndTime=now,
                    Period=3600,
                    Statistics=["Average"],
                )
                points = [p["Average"] for p in stats["Datapoints"]]
                if not points:
                    continue
                avg = sum(points) / len(points)
                if avg < CPU_THRESHOLD:
                    results.append(finding(
                        "IDLE_EC2", instance_id, "MEDIUM",
                        f"{inst['InstanceType']} averaged {avg:.1f}% CPU in the last 24h",
                    ))
    return results


def find_unattached_volumes():
    """EBS volumes that are not attached to any instance (you still pay for them)."""
    results = []
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "status", "Values": ["available"]}]
    )
    for page in pages:
        for vol in page["Volumes"]:
            results.append(finding(
                "UNATTACHED_EBS", vol["VolumeId"], "LOW",
                f"{vol['Size']} GiB {vol['VolumeType']} volume is not attached",
            ))
    return results


def find_public_buckets():
    """Buckets that are public, or that have not fully enabled Block Public Access."""
    results = []
    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            fully_blocked = all(cfg.values())
        except ClientError as err:
            if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                fully_blocked = False
            else:
                continue
        is_public = False
        try:
            is_public = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except ClientError:
            pass  # no bucket policy
        if is_public:
            results.append(finding("PUBLIC_S3", name, "HIGH", "Bucket policy makes it public"))
        elif not fully_blocked:
            results.append(finding("PUBLIC_S3", name, "MEDIUM", "Block Public Access is not fully enabled"))
    return results


def find_old_access_keys():
    """Active IAM access keys at or past the maximum age."""
    results = []
    now = dt.datetime.now(dt.timezone.utc)
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            keys = iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] != "Active":
                    continue
                age = (now - key["CreateDate"]).days
                if age >= KEY_MAX_AGE_DAYS:
                    results.append(finding(
                        "OLD_ACCESS_KEY", f"{user['UserName']}/{key['AccessKeyId']}", "HIGH",
                        f"Active key is {age} days old (limit {KEY_MAX_AGE_DAYS})",
                    ))
    return results


def lambda_handler(event, context):
    scan_id = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    all_findings = []
    for check in (find_idle_ec2, find_unattached_volumes, find_public_buckets, find_old_access_keys):
        try:
            all_findings += check()
        except Exception as err:  # one failing check must not stop the others
            print(f"{check.__name__} failed: {err}")

    expires_at = int(time.time()) + 30 * 24 * 3600  # DynamoDB deletes items after 30 days
    with table.batch_writer() as batch:
        for f in all_findings:
            batch.put_item(Item={
                "scan_id": scan_id,
                "finding_id": f"{f['check']}#{f['resource']}",
                "expires_at": expires_at,
                **f,
            })

    if all_findings:
        lines = [f"[{f['severity']}] {f['check']}: {f['resource']} - {f['detail']}" for f in all_findings]
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject=f"AWS Watchdog: {len(all_findings)} finding(s)",
            Message="\n".join(lines),
        )

    print(f"Scan {scan_id} complete: {len(all_findings)} findings")
    return {"scan_id": scan_id, "findings": len(all_findings)}
