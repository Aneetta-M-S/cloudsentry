import boto3

s3 = boto3.client('s3')

def get_all_buckets():
    response = s3.list_buckets()
    return [bucket['Name'] for bucket in response['Buckets']]

import json

def is_bucket_public(bucket_name):
    findings = []

    try:
        pab = s3.get_public_access_block(Bucket=bucket_name)
        config = pab['PublicAccessBlockConfiguration']
        if not all(config.values()):
            findings.append("Block Public Access is NOT fully enabled")
    except s3.exceptions.ClientError:
        findings.append("No Block Public Access configuration set")

    try:
        policy_response = s3.get_bucket_policy(Bucket=bucket_name)
        policy = json.loads(policy_response['Policy'])
        for statement in policy.get('Statement', []):
            principal = statement.get('Principal')
            if principal == '*' or principal == {'AWS': '*'}:
                findings.append("Bucket policy allows public access (Principal: *)")
    except s3.exceptions.ClientError:
        pass

    return findings

if __name__ == "__main__":
    buckets = get_all_buckets()
    for bucket in buckets:
        issues = is_bucket_public(bucket)
        if issues:
            print(f"[!] {bucket} - PUBLIC ACCESS RISK")
            for issue in issues:
                print(f"    - {issue}")
        else:
            print(f"[OK] {bucket} - looks fine")