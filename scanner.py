import boto3
import json
from datetime import datetime, UTC

s3 = boto3.client('s3')
ec2 = boto3.client('ec2', region_name='ap-southeast-2')
iam = boto3.client('iam')

SEVERITY = {
    "public_bucket": "HIGH",
    "block_public_access_disabled": "MEDIUM",
    "open_ssh": "HIGH",
    "no_mfa": "MEDIUM"
}

def run_scan():
    findings = []

    # S3 checks
    buckets = [b['Name'] for b in s3.list_buckets()['Buckets']]
    for bucket in buckets:
        try:
            pab = s3.get_public_access_block(Bucket=bucket)
            if not all(pab['PublicAccessBlockConfiguration'].values()):
                findings.append({
                    "resource": bucket, "type": "S3 Bucket",
                    "issue": "Block Public Access not fully enabled",
                    "severity": SEVERITY["block_public_access_disabled"]
                })
        except s3.exceptions.ClientError:
            pass

        try:
            policy = json.loads(s3.get_bucket_policy(Bucket=bucket)['Policy'])
            for stmt in policy.get('Statement', []):
                if stmt.get('Principal') in ('*', {'AWS': '*'}):
                    findings.append({
                        "resource": bucket, "type": "S3 Bucket",
                        "issue": "Bucket policy allows public access",
                        "severity": SEVERITY["public_bucket"]
                    })
        except s3.exceptions.ClientError:
            pass

    # Security group checks
    groups = ec2.describe_security_groups()['SecurityGroups']
    for sg in groups:
        for rule in sg.get('IpPermissions', []):
            for ip_range in rule.get('IpRanges', []):
                if ip_range.get('CidrIp') == '0.0.0.0/0' and rule.get('FromPort') == 22:
                    findings.append({
                        "resource": sg['GroupName'], "type": "Security Group",
                        "issue": "SSH open to 0.0.0.0/0",
                        "severity": SEVERITY["open_ssh"]
                    })

    # IAM checks
    users = [u['UserName'] for u in iam.list_users()['Users']]
    for user in users:
        mfa = iam.list_mfa_devices(UserName=user)['MFADevices']
        if not mfa:
            findings.append({
                "resource": user, "type": "IAM User",
                "issue": "No MFA device enabled",
                "severity": SEVERITY["no_mfa"]
            })

    return findings

def generate_report(findings):
    high = sum(1 for f in findings if f['severity'] == 'HIGH')
    medium = sum(1 for f in findings if f['severity'] == 'MEDIUM')
    score = max(0, 100 - (high * 15) - (medium * 5))

    report = {
        "scan_time": datetime.now(UTC).isoformat(),
        "score": score,
        "total_findings": len(findings),
        "high_severity": high,
        "medium_severity": medium,
        "findings": findings
    }

    with open("report.json", "w") as f:
        json.dump(report, f, indent=2)

    return report

if __name__ == "__main__":
    findings = run_scan()
    report = generate_report(findings)
    print(f"Security Score: {report['score']}/100")
    print(f"Total findings: {report['total_findings']} (HIGH: {report['high_severity']}, MEDIUM: {report['medium_severity']})\n")
    for f in findings:
        print(f"[{f['severity']}] {f['type']} '{f['resource']}': {f['issue']}")