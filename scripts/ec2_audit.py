#!/usr/bin/env python3
"""
EC2 Security Audit Script

- Lists EC2 instances in the configured region
- Flags:
  - Instances with public IPs
  - Security groups allowing 0.0.0.0/0 on:
      * SSH (22)
      * RDP (3389)
      * HTTP (80)
      * HTTPS (443)
      * or ALL ports/protocols
- Safe to run even if credentials are invalid; it will just print a clear error.
"""

import boto3
import botocore
import datetime
from collections import defaultdict

PROFILE_NAME = "cloudsec-lab"


def get_session(profile_name: str) -> boto3.Session | None:
    """Create a boto3 session for a given profile, with basic error handling."""
    try:
        session = boto3.Session(profile_name=profile_name)
        return session
    except botocore.exceptions.ProfileNotFound as e:
        print(f"[!] AWS profile '{profile_name}' not found: {e}")
        return None


def print_header(session: boto3.Session | None) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    print("=" * 60)
    print("AWS EC2 SECURITY AUDIT")
    print(f"Profile: {PROFILE_NAME}")
    if session:
        print(f"Region : {session.region_name or 'from AWS config'}")
    print(f"Timestamp (UTC): {now}")
    print("=" * 60)
    print()


def load_security_groups(ec2_client, sg_ids):
    """Fetch security group details for the given IDs."""
    if not sg_ids:
        return {}

    try:
        resp = ec2_client.describe_security_groups(GroupIds=list(sg_ids))
    except botocore.exceptions.ClientError as e:
        print(f"[!] Error describing security groups: {e}")
        return {}

    sg_map = {}
    for sg in resp.get("SecurityGroups", []):
        sg_map[sg["GroupId"]] = sg
    return sg_map


def analyze_sg_rules(sg):
    """
    Analyse a security group's inbound rules for risky patterns.

    Returns a dict with flags:
      - allows_ssh_anywhere
      - allows_rdp_anywhere
      - allows_http_anywhere
      - allows_https_anywhere
      - allows_all_tcp_anywhere
      - allows_all_protocols_anywhere
    """
    flags = {
        "allows_ssh_anywhere": False,
        "allows_rdp_anywhere": False,
        "allows_http_anywhere": False,
        "allows_https_anywhere": False,
        "allows_all_tcp_anywhere": False,
        "allows_all_protocols_anywhere": False,
    }

    for rule in sg.get("IpPermissions", []):
        ip_ranges = [r.get("CidrIp") for r in rule.get("IpRanges", [])]
        if "0.0.0.0/0" not in ip_ranges:
            continue  # we only care about "open to the world"

        ip_protocol = rule.get("IpProtocol")
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort")

        # All protocols from anywhere (VERY bad)
        if ip_protocol == "-1":
            flags["allows_all_protocols_anywhere"] = True
            continue

        # Protocol-specific rules
        if ip_protocol in ("tcp", "6"):
            if from_port == 22 or to_port == 22:
                flags["allows_ssh_anywhere"] = True
            if from_port == 3389 or to_port == 3389:
                flags["allows_rdp_anywhere"] = True
            if from_port == 80 or to_port == 80:
                flags["allows_http_anywhere"] = True
            if from_port == 443 or to_port == 443:
                flags["allows_https_anywhere"] = True

            # Wide open TCP range
            if from_port == 0 and to_port == 65535:
                flags["allows_all_tcp_anywhere"] = True

    return flags


def audit_ec2_instances(session: boto3.Session) -> None:
    try:
        ec2 = session.client("ec2")
        paginator = ec2.get_paginator("describe_instances")
        pages = paginator.paginate()
    except botocore.exceptions.ClientError as e:
        print(f"[!] AWS ClientError: {e}")
        return
    except botocore.exceptions.NoCredentialsError as e:
        print(f"[!] No AWS credentials found: {e}")
        return
    except botocore.exceptions.PartialCredentialsError as e:
        print(f"[!] Partial credentials error: {e}")
        return

    instances = []
    sg_ids = set()

    try:
        for page in pages:
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    instances.append(instance)
                    for sg in instance.get("SecurityGroups", []):
                        sg_ids.add(sg["GroupId"])
    except botocore.exceptions.ClientError as e:
        print(f"[!] Error listing instances: {e}")
        return

    if not instances:
        print("[i] No EC2 instances found in this region.")
        return

    sg_map = load_security_groups(ec2, sg_ids)

    print("Found EC2 instances:\n")
    high_risk_summary = defaultdict(list)

    for i in instances:
        instance_id = i.get("InstanceId")
        state = i.get("State", {}).get("Name", "unknown")
        public_ip = i.get("PublicIpAddress")
        private_ip = i.get("PrivateIpAddress")
        name_tag = next(
            (t["Value"] for t in i.get("Tags", []) if t.get("Key") == "Name"),
            "(no-Name-tag)",
        )

        sg_list = i.get("SecurityGroups", [])
        sg_desc = ", ".join(f"{sg['GroupId']}({sg['GroupName']})" for sg in sg_list) or "None"

        print(f"Instance ID : {instance_id}")
        print(f"Name        : {name_tag}")
        print(f"State       : {state}")
        print(f"Private IP  : {private_ip}")
        print(f"Public IP   : {public_ip or '-'}")
        print(f"SGs         : {sg_desc}")

        risky_findings = []

        if public_ip:
            risky_findings.append("Public IP assigned")

        # Analyse SG rules
        for sg in sg_list:
            sg_id = sg["GroupId"]
            sg_detail = sg_map.get(sg_id)
            if not sg_detail:
                continue

            flags = analyze_sg_rules(sg_detail)

            if flags["allows_all_protocols_anywhere"]:
                risky_findings.append(f"SG {sg_id} allows ALL protocols from 0.0.0.0/0")
                high_risk_summary["all_protocols_anywhere"].append(instance_id)

            if flags["allows_all_tcp_anywhere"]:
                risky_findings.append(f"SG {sg_id} allows ALL TCP ports 0-65535 from 0.0.0.0/0")
                high_risk_summary["all_tcp_anywhere"].append(instance_id)

            if flags["allows_ssh_anywhere"]:
                risky_findings.append(f"SG {sg_id} allows SSH (22) from 0.0.0.0/0")
                high_risk_summary["ssh_anywhere"].append(instance_id)

            if flags["allows_rdp_anywhere"]:
                risky_findings.append(f"SG {sg_id} allows RDP (3389) from 0.0.0.0/0")
                high_risk_summary["rdp_anywhere"].append(instance_id)

            if flags["allows_http_anywhere"]:
                risky_findings.append(f"SG {sg_id} allows HTTP (80) from 0.0.0.0/0")
                high_risk_summary["http_anywhere"].append(instance_id)

            if flags["allows_https_anywhere"]:
                risky_findings.append(f"SG {sg_id} allows HTTPS (443) from 0.0.0.0/0")
                high_risk_summary["https_anywhere"].append(instance_id)

        if risky_findings:
            print("  [!] Risky findings:")
            for rf in risky_findings:
                print(f"      - {rf}")
        else:
            print("  [+] No high-risk SG or exposure detected for this instance.")

        print("-" * 60)

    # Summary section
    print("\n=== HIGH-RISK SUMMARY ===")
    if not high_risk_summary:
        print("[+] No high-risk patterns detected across instances.")
    else:
        for category, inst_ids in high_risk_summary.items():
            unique_ids = sorted(set(inst_ids))
            print(f"- {category}: {', '.join(unique_ids)}")


def main():
    session = get_session(PROFILE_NAME)
    print_header(session)

    if not session:
        print("[!] Cannot proceed without a valid AWS profile. Exiting.")
        return

    try:
        audit_ec2_instances(session)
    except botocore.exceptions.ClientError as e:
        print(f"[!] AWS ClientError while auditing EC2: {e}")
    except botocore.exceptions.NoCredentialsError as e:
        print(f"[!] No credentials found: {e}")
    except botocore.exceptions.PartialCredentialsError as e:
        print(f"[!] Partial credentials error: {e}")


if __name__ == "__main__":
    main()
