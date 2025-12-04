#!/usr/bin/env python3
"""
cloudtrail_audit.py

CloudTrail security audit:
- Lists CloudTrails in the account
- Checks:
  - Is logging enabled?
  - Is it multi-region?
  - Are global service events included?
  - Is log file validation enabled?
  - Is the S3 log bucket encrypted?
  - Does the S3 log bucket enforce HTTPS (aws:SecureTransport)?

Safe to run even if credentials are invalid (prints clear errors).

Uses the `cloudsec-lab` profile from ~/.aws/config.
"""

import boto3
from botocore.exceptions import ClientError, ProfileNotFound
import datetime
import json
import sys

PROFILE_NAME = "cloudsec-lab"
REPORT_HEADER = "=" * 60


def get_session():
    """Return a boto3 session using the configured profile."""
    try:
        return boto3.Session(profile_name=PROFILE_NAME)
    except ProfileNotFound:
        print(f"[!] AWS profile '{PROFILE_NAME}' not found. "
              f"Configure it in ~/.aws/credentials and ~/.aws/config.")
        sys.exit(1)


def get_s3_client(session):
    return session.client("s3")


def get_cloudtrail_client(session):
    return session.client("cloudtrail")


def list_trails(ct):
    try:
        resp = ct.describe_trails(includeShadowTrails=False)
        return resp.get("trailList", [])
    except ClientError as e:
        print(f"[!] Error describing CloudTrails: {e}")
        return []


def get_trail_status(ct, trail_name):
    try:
        return ct.get_trail_status(Name=trail_name)
    except ClientError as e:
        print(f"    [!] Error getting status for trail {trail_name}: {e}")
        return {}


def bucket_has_encryption(s3, bucket):
    """Return True if bucket has default SSE enabled."""
    try:
        resp = s3.get_bucket_encryption(Bucket=bucket)
        rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        return len(rules) > 0
    except ClientError as e:
        # No encryption config or no bucket
        code = e.response["Error"]["Code"]
        if code in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchBucket"):
            return False
        print(f"    [!] Error getting encryption for bucket {bucket}: {e}")
        return False


def bucket_requires_https(s3, bucket):
    """
    Check if bucket policy enforces HTTPS using aws:SecureTransport deny rule.
    This is a common pattern for forcing TLS.
    """
    try:
        resp = s3.get_bucket_policy(Bucket=bucket)
        policy_str = resp.get("Policy", "")
        if not policy_str:
            return False

        doc = json.loads(policy_str)
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):  # sometimes single statement
            statements = [statements]

        for stmt in statements:
            effect = stmt.get("Effect", "")
            condition = stmt.get("Condition", {})
            bool_cond = condition.get("Bool", {}) or condition.get("BoolIfExists", {})
            secure_transport = bool_cond.get("aws:SecureTransport")

            # Typical pattern: Deny when aws:SecureTransport == "false"
            if effect == "Deny" and secure_transport == "false":
                return True

        return False

    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("NoSuchBucketPolicy", "NoSuchBucket"):
            return False
        print(f"    [!] Error getting bucket policy for {bucket}: {e}")
        return False
    except json.JSONDecodeError:
        print(f"    [!] Could not parse bucket policy JSON for {bucket}")
        return False


def audit_cloudtrail():
    # Use timezone-aware UTC to avoid deprecation warnings
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

    print(REPORT_HEADER)
    print("AWS CLOUDTRAIL SECURITY AUDIT")
    print(f"Profile: {PROFILE_NAME}")
    print(f"Timestamp (UTC): {now_utc}")
    print(REPORT_HEADER)
    print()

    session = get_session()
    ct = get_cloudtrail_client(session)
    s3 = get_s3_client(session)

    trails = list_trails(ct)
    if not trails:
        print("[i] No CloudTrails found or unable to list trails.")
        return

    not_logging = []
    not_multi_region = []
    no_log_validation = []
    no_global_events = []
    unencr_log_buckets = []
    no_https_enforced_buckets = []

    for trail in trails:
        name = trail.get("Name")
        home_region = trail.get("HomeRegion")
        is_multi_region = trail.get("IsMultiRegionTrail", False)
        include_global = trail.get("IncludeGlobalServiceEvents", False)
        log_file_validation = trail.get("LogFileValidationEnabled", False)
        s3_bucket = trail.get("S3BucketName")
        s3_prefix = trail.get("S3KeyPrefix", "")

        print(f"[+] Trail: {name}")
        print(f"    - Home region:              {home_region}")
        print(f"    - Multi-region:             {is_multi_region}")
        print(f"    - Include global services:  {include_global}")
        print(f"    - Log file validation:      {log_file_validation}")
        print(f"    - S3 log bucket:            {s3_bucket or 'N/A'}")
        if s3_prefix:
            print(f"    - S3 key prefix:            {s3_prefix}")

        status = get_trail_status(ct, name)
        is_logging = status.get("IsLogging", False)
        print(f"    - Is logging:               {is_logging}")

        if not is_logging:
            not_logging.append(name)
        if not is_multi_region:
            not_multi_region.append(name)
        if not log_file_validation:
            no_log_validation.append(name)
        if not include_global:
            no_global_events.append(name)

        # Check log bucket hardening if defined
        if s3_bucket:
            enc = bucket_has_encryption(s3, s3_bucket)
            https_only = bucket_requires_https(s3, s3_bucket)

            print(f"    - Bucket encryption:        {'ENABLED' if enc else 'NOT SET'}")
            print(f"    - Enforce HTTPS (policy):   {'YES' if https_only else 'NO'}")

            if not enc:
                unencr_log_buckets.append(s3_bucket)
            if not https_only:
                no_https_enforced_buckets.append(s3_bucket)

        print()

    # Summary
    print(REPORT_HEADER)
    print("SUMMARY")
    print(REPORT_HEADER)

    print(f"\n[!] Trails not logging: {len(not_logging)}")
    for t in not_logging:
        print(f"    - {t}")

    print(f"\n[!] Trails not multi-region: {len(not_multi_region)}")
    for t in not_multi_region:
        print(f"    - {t}")

    print(f"\n[!] Trails without log file validation: {len(no_log_validation)}")
    for t in no_log_validation:
        print(f"    - {t}")

    print(f"\n[!] Trails without global service events: {len(no_global_events)}")
    for t in no_global_events:
        print(f"    - {t}")

    # Use set() so duplicate bucket names are not printed multiple times
    unencr_log_buckets = list(set(unencr_log_buckets))
    no_https_enforced_buckets = list(set(no_https_enforced_buckets))

    print(f"\n[!] Log buckets without default encryption: {len(unencr_log_buckets)}")
    for b in unencr_log_buckets:
        print(f"    - {b}")

    print(f"\n[!] Log buckets NOT enforcing HTTPS (aws:SecureTransport): {len(no_https_enforced_buckets)}")
    for b in no_https_enforced_buckets:
        print(f"    - {b}")

    print("\n[i] CloudTrail audit complete.")


if __name__ == "__main__":
    try:
        audit_cloudtrail()
    except ClientError as e:
        print(f"[!] AWS ClientError: {e}")
        sys.exit(1)
