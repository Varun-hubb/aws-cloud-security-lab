"""Auto-remediation Lambda.

Triggered by EventBridge when CloudTrail records:
  - an S3 change that could make a bucket public -> turn Block Public Access back on
  - a new security group inbound rule            -> remove SSH/RDP open to the internet
Then sends an alert through SNS.
"""
import json
import os

import boto3
from botocore.exceptions import ClientError

s3 = boto3.client("s3")
ec2 = boto3.client("ec2")
sns = boto3.client("sns")

TOPIC_ARN = os.environ["TOPIC_ARN"]
OWN_ROLE = os.environ.get("ROLE_NAME", "lab-auto-remediate-role")

RISKY_PORTS = (22, 3389)
OPEN_V4 = "0.0.0.0/0"
OPEN_V6 = "::/0"
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def handler(event, context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName", "")
    actor = detail.get("userIdentity", {}).get("arn", "unknown")
    print(json.dumps({"eventName": event_name, "actor": actor}))

    # Ignore the changes this function makes itself, so it never loops.
    if OWN_ROLE in actor:
        print("Change made by this function. Skipping.")
        return {"action": "skipped-own-change"}

    if detail.get("eventSource") == "s3.amazonaws.com":
        return fix_bucket(detail, event_name, actor)
    if event_name == "AuthorizeSecurityGroupIngress":
        return fix_security_group(detail, actor)
    return {"action": "ignored"}


def fix_bucket(detail, event_name, actor):
    bucket = (detail.get("requestParameters") or {}).get("bucketName")
    if not bucket:
        return {"action": "no-bucket-in-event"}

    try:
        current = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            current = {}
        else:
            raise

    if all(current.get(key) for key in FULL_BLOCK):
        print(f"{bucket}: Block Public Access already fully on.")
        return {"action": "already-safe", "bucket": bucket}

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=FULL_BLOCK)
    notify(
        f"Auto-fixed: S3 bucket {bucket} made private again",
        f"Event: {event_name}\nBy: {actor}\nBucket: {bucket}\n\n"
        f"Before: {json.dumps(current)}\nAfter: all four Block Public Access settings ON.",
    )
    return {"action": "blocked-public-access", "bucket": bucket}


def fix_security_group(detail, actor):
    group_id = (detail.get("requestParameters") or {}).get("groupId")
    if not group_id:
        return {"action": "no-group-in-event"}

    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    removed = []

    for perm in group.get("IpPermissions", []):
        protocol = perm.get("IpProtocol")
        from_port, to_port = perm.get("FromPort"), perm.get("ToPort")
        all_traffic = protocol == "-1"
        covers_risky_port = all_traffic or (
            from_port is not None
            and any(from_port <= port <= to_port for port in RISKY_PORTS)
        )
        if not covers_risky_port:
            continue

        open_v4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") == OPEN_V4]
        open_v6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == OPEN_V6]
        if not (open_v4 or open_v6):
            continue

        revoke = {"IpProtocol": protocol}
        if from_port is not None:
            revoke["FromPort"] = from_port
            revoke["ToPort"] = to_port
        if open_v4:
            revoke["IpRanges"] = [{"CidrIp": OPEN_V4}]
        if open_v6:
            revoke["Ipv6Ranges"] = [{"CidrIpv6": OPEN_V6}]

        ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=[revoke])
        ports = "all" if all_traffic else f"{from_port}-{to_port}"
        removed.append(f"{protocol} ports {ports} from the internet")

    if not removed:
        return {"action": "nothing-risky", "group": group_id}

    notify(
        f"Auto-fixed: risky inbound rule removed from {group_id}",
        f"By: {actor}\nSecurity group: {group_id} ({group.get('GroupName')})\n"
        "Removed:\n- " + "\n- ".join(removed),
    )
    return {"action": "revoked", "group": group_id, "removed": removed}


def notify(subject, message):
    print(subject)
    sns.publish(TopicArn=TOPIC_ARN, Subject=subject[:100], Message=message)
