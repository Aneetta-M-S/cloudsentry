import boto3

ec2 = boto3.client('ec2',region_name='ap-southeast-2')
def get_all_security_groups():
    response = ec2.describe_security_groups()
    return response['SecurityGroups']

def check_open_ports(sg):
    findings = []
    risky_ports = {22: "SSH", 3389: "RDP"}  # add more later if you want

    for rule in sg.get('IpPermissions', []):
        from_port = rule.get('FromPort')
        to_port = rule.get('ToPort')

        for ip_range in rule.get('IpRanges', []):
            cidr = ip_range.get('CidrIp')
            if cidr == '0.0.0.0/0':
                if from_port in risky_ports:
                    findings.append(f"{risky_ports[from_port]} (port {from_port}) open to the entire internet (0.0.0.0/0)")
                elif from_port is None:
                    findings.append("ALL ports open to the entire internet (0.0.0.0/0)")

    return findings

if __name__ == "__main__":
    groups = get_all_security_groups()
    for sg in groups:
        name = sg.get('GroupName', 'Unknown')
        issues = check_open_ports(sg)
        if issues:
            print(f"[!] {name} ({sg['GroupId']}) - EXPOSURE RISK")
            for issue in issues:
                print(f"    - {issue}")
        else:
            print(f"[OK] {name} ({sg['GroupId']}) - no obvious open-to-world rules")