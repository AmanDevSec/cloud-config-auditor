import argparse
import json


def audit(config):
    findings = []
    def add(resource, rule, severity, remediation):
        findings.append(dict(resource=resource, rule=rule, severity=severity, remediation=remediation))
    for bucket in config.get('buckets', []):
        name = bucket['name']
        if bucket.get('public_access_blocked') is not True:
            add(name, 'PUBLIC_STORAGE', 'high', 'Block public access unless explicitly approved.')
        if bucket.get('encryption_enabled') is not True:
            add(name, 'STORAGE_ENCRYPTION', 'medium', 'Verify encryption at rest is enabled.')
    for user in config.get('users', []):
        if user.get('mfa_enabled') is not True:
            add(user['name'], 'MFA_MISSING', 'high', 'Require MFA for interactive users.')
    for group in config.get('security_groups', []):
        for rule in group.get('ingress', []):
            if rule.get('cidr') in ('0.0.0.0/0', '::/0') and rule.get('port') in (22, 3389, 'all'):
                add(group['name'], 'PUBLIC_ADMIN_ACCESS', 'high', 'Restrict administrative ingress to approved networks.')
    return findings


if __name__ == '__main__':
    p = argparse.ArgumentParser(description='Audit a fictional cloud configuration JSON')
    p.add_argument('config')
    a = p.parse_args()
    with open(a.config, encoding='utf-8') as f:
        print(json.dumps(audit(json.load(f)), indent=2))
