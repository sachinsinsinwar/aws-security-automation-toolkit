#!/usr/bin/env python3
"""
IAM Security Audit Script

Checks:
- Account password policy
- All IAM users
- Access keys (age + status)
- MFA devices per user

Safe to run even if AWS credentials/profile are not configured:
it will just print a clear message and exit.
"""

import sys
import datetime
from typing import List, Dict, Any

import boto3
from botocore.exceptions import ProfileNotFound, NoCredentialsError, ClientError

AWS_PROFILE = "cloudsec-lab"
AWS_REGION = "ap-south-1"


def get_iam_client():
    """Return a boto3 IAM client using the configured profile."""
    try:
        session = boto3.Session(profile_name=AWS_PROFILE, region_name=AWS_REGION)
        return session.client("iam")
    except ProfileNotFound:
        print(f"[!] AWS profile '{AWS_PROFILE}' not found in ~/.aws/credentials.")
        print("    Configure it with: aws configure --profile cloudsec-lab")
        return None
    except Exception as e:
        print(f"[!] Unexpected error creating IAM client: {e}")
        return None


def get_password_policy(iam) -> Dict[str, Any]:
    """Fetch the account password policy, if it exists."""
    try:
        resp = iam.get_account_password_policy()
        return resp.get("PasswordPolicy", {})
    except iam.exceptions.NoSuchEntityException:
        # No password policy set
        return {}
    except ClientError as e:
        print(f"[!] Error getting password policy: {e}")
        return {}


def list_iam_users(iam) -> List[Dict[str, Any]]:
    """List all IAM users with pagination."""
    users: List[Dict[str, Any]] = []
    paginator = iam.get_paginator("list_users")

    for page in paginator.paginate():
        users.extend(page.get("Users", []))

    return users


def list_access_keys_for_user(iam, user_name: str) -> List[Dict[str, Any]]:
    """List all access keys for a given user."""
    keys: List[Dict[str, Any]] = []
    try:
        resp = iam.list_access_keys(UserName=user_name)
        keys = resp.get("AccessKeyMetadata", [])
    except ClientError as e:
        print(f"[!] Error listing access keys for {user_name}: {e}")
    return keys


def list_mfa_for_user(iam, user_name: str) -> List[Dict[str, Any]]:
    """List MFA devices attached to a given user."""
    try:
        resp = iam.list_mfa_devices(UserName=user_name)
        return resp.get("MFADevices", [])
    except ClientError as e:
        print(f"[!] Error listing MFA devices for {user_name}: {e}")
        return []


def days_between(d1: datetime.datetime, d2: datetime.datetime) -> int:
    return (d2 - d1).days


def audit_iam():
    iam = get_iam_client()
    if iam is None:
        # No client means no usable profile/creds
        sys.exit(1)

    now = datetime.datetime.utcnow()

    print("=== IAM ACCOUNT PASSWORD POLICY ===")
    policy = get_password_policy(iam)
    if not policy:
        print("  [!] No password policy is set for this account.")
    else:
        for key in sorted(policy.keys()):
            print(f"  {key}: {policy[key]}")
    print()

    print("=== IAM USERS / KEYS / MFA ===")
    users = list_iam_users(iam)
    if not users:
        print("  [!] No IAM users found.")
        return

    weak_findings = []

    for user in users:
        user_name = user["UserName"]
        create_date = user.get("CreateDate")
        user_age_days = days_between(create_date.replace(tzinfo=None), now) if create_date else "N/A"

        # Access keys
        keys = list_access_keys_for_user(iam, user_name)
        mfa_devices = list_mfa_for_user(iam, user_name)

        has_mfa = len(mfa_devices) > 0
        active_keys = [k for k in keys if k.get("Status") == "Active"]

        print(f"- User: {user_name}")
        print(f"  Created: {create_date} (~{user_age_days} days ago)")
        print(f"  MFA enabled: {'YES' if has_mfa else 'NO'}")

        if not has_mfa:
            weak_findings.append(f"User {user_name} has NO MFA enabled.")

        if not keys:
            print("  Access keys: None")
        else:
            print("  Access keys:")
            for k in keys:
                kid = k["AccessKeyId"]
                status = k["Status"]
                k_created = k["CreateDate"]
                key_age = days_between(k_created.replace(tzinfo=None), now)
                print(f"    - {kid} | status={status} | age={key_age} days")

                if status == "Active" and key_age > 90:
                    weak_findings.append(
                        f"User {user_name} has an ACTIVE key ({kid}) older than 90 days ({key_age} days)."
                    )
        print()

    print("=== SUMMARY / POTENTIAL ISSUES ===")
    if not weak_findings:
        print("  No obvious IAM issues detected (based on this simple check).")
    else:
        for item in weak_findings:
            print(f"  - {item}")


def main():
    try:
        audit_iam()
    except NoCredentialsError:
        print("[!] No AWS credentials found. Configure them using:")
        print("    aws configure --profile cloudsec-lab")
    except ClientError as e:
        print(f"[!] AWS ClientError: {e}")
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
    except Exception as e:
        print(f"[!] Unexpected error: {e}")


if __name__ == "__main__":
    main()
