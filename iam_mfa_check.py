import boto3

iam = boto3.client('iam')
def get_all_users():
    response = iam.list_users()
    return [user['UserName'] for user in response['Users']]
def has_mfa(username):
    response = iam.list_mfa_devices(UserName=username)
    return len(response['MFADevices']) > 0

if __name__ == "__main__":
    users = get_all_users()
    for username in users:
        if has_mfa(username):
            print(f"[OK] {username} - MFA enabled")
        else:
            print(f"[!] {username} - NO MFA - HIGH RISK")