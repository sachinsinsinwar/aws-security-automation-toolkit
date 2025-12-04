#!/usr/bin/env python3
"""
s3_audit.py

S3 security audit:
- Detects publicly accessible buckets
- Checks for missing default encryption
- Checks for missing Block Public Access
- Prints a clean summary (and is safe if credentials are invalid)

This uses the `cloudsec-lab` profile from ~/.aws/config.
"""

import boto3
from botocore.exceptions import ClientError, ProfileNotFound
import datetime
import sys


PROFILE_NAME = "cloudsec-lab"
REPORT_HEADER = "=" * 60


def get_s3_client():
    """Return a boto3 S3 client using the configured profile."""
    try:
        session = boto3.Session(profile_name=PROFILE_NAME)
    except ProfileNotFound:
        print(f"[!] AWS profile '{PROFILE_NAME}' not found. "
              f"Configure it in ~/.aws/credentials and ~/.aws/config.")
        sys.exit(1)
    return session.client("s3")


def list_buckets(s3):
    try:
        resp = s3.list_buckets()
        return [b["Name"] for b in resp.get("Buckets", [])]
    except ClientError as e:
        print(f"[!] Error listing buckets: {e}")
        return []


def get_public_access_block(s3, bucket):
    try:
        resp = s3.get_public_access_block(Bucket=bucket)
        return resp.get("PublicAccessBlockConfiguration", {})
    except ClientError as e:
        # Many buckets simply don't have this set – treat as "not configured"
        if e.response["Error"]["Code"] in ("NoSuchPublicAccessBlockConfiguration", "NoSuchBucket"):
            return {}
        print(f"    [!] Error getting public access block for {bucket}: {e}")
        return {}


def is_bucket_public_by_acl(s3, bucket):
    """Check if bucket ACL grants access to AllUsers or AuthenticatedUsers."""
    try:
        acl = s3.get_bucket_acl(Bucket=bucket)
        for grant in acl.get("Grants", []):
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                return True
        return False
    except ClientError as e:
        # If we can't read ACL (no perms), just log and move on
        print(f"    [!] Error getting ACL for {bucket}: {e}")
        return False


def is_bucket_public_by_policy(s3, bucket):
    """Check bucket policy status, if available."""
    try:
        status = s3.get_bucket_policy_status(Bucket=bucket)
        return status.get("PolicyStatus", {}).get("IsPublic", False)
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchBucketPolicy", "NoSuchBucket"):
            return False
        print(f"    [!] Error getting policy status for {bucket}: {e}")
        return False


def is_bucket_encrypted(s3, bucket):
    """Return True if bucket has default encryption enabled."""
    try:
        resp = s3.get_bucket_encryption(Bucket=bucket)
        rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        return len(rules) > 0
    except ClientError as e:
        # If no encryption config, AWS raises an error
        if e.response["Error"]["Code"] in ("ServerSideEncryptionConfigurationNotFoundError", "NoSuchBucket"):
            return False
        print(f"    [!] Error getting encryption for {bucket}: {e}")
        return False


def audit_s3():
    print(REPORT_HEADER)
    print("AWS S3 SECURITY AUDIT")
    print(f"Profile: {PROFILE_NAME}")
    print(f"Timestamp (UTC): {datetime.datetime.utcnow().isoformat()}Z")
    print(REPORT_HEADER)
    print()

    s3 = get_s3_client()
    buckets = list_buckets(s3)

    if not buckets:
        print("[i] No buckets found or unable to list buckets.")
        return

    public_buckets = []
    unencrypted_buckets = []
    no_public_block_buckets = []

    for bucket in buckets:
        print(f"[+] Checking bucket: {bucket}")

        pab = get_public_access_block(s3, bucket)
        block_public_acls = pab.get("BlockPublicAcls", False)
        block_public_policy = pab.get("BlockPublicPolicy", False)
        restrict_public_buckets = pab.get("RestrictPublicBuckets", False)

        is_public_acl = is_bucket_public_by_acl(s3, bucket)
        is_public_policy = is_bucket_public_by_policy(s3, bucket)
        encrypted = is_bucket_encrypted(s3, bucket)

        if is_public_acl or is_public_policy:
            public_buckets.append(bucket)

        if not encrypted:
            unencrypted_buckets.append(bucket)

        if not (block_public_acls and block_public_policy and restrict_public_buckets):
            no_public_block_buckets.append(bucket)

        print(f"    - Public by ACL:     {is_public_acl}")
        print(f"    - Public by Policy:  {is_public_policy}")
        print(f"    - Default encryption: {'ENABLED' if encrypted else 'NOT SET'}")
        print(f"    - BlockPublicAcls:   {block_public_acls}")
        print(f"    - BlockPublicPolicy: {block_public_policy}")
        print(f"    - RestrictPublic:    {restrict_public_buckets}")
        print()

    print(REPORT_HEADER)
    print("SUMMARY")
    print(REPORT_HEADER)

    print(f"\n[!] Public buckets (ACL or Policy): {len(public_buckets)}")
    for b in public_buckets:
        print(f"    - {b}")

    print(f"\n[!] Buckets without default encryption: {len(unencrypted_buckets)}")
    for b in unencrypted_buckets:
        print(f"    - {b}")

    print(f"\n[!] Buckets without full Block Public Access: {len(no_public_block_buckets)}")
    for b in no_public_block_buckets:
        print(f"    - {b}")

    print("\n[i] Audit complete.")


if __name__ == "__main__":
    try:
        audit_s3()
    except ClientError as e:
        print(f"[!] AWS ClientError: {e}")
        sys.exit(1)
