import unittest
from audit import audit

class AuditTests(unittest.TestCase):
    def test_insecure_bucket(self):
        findings = audit({'buckets':[{'name':'demo','public_access_blocked':False,'encryption_enabled':False}]})
        self.assertEqual({f['rule'] for f in findings}, {'PUBLIC_STORAGE','STORAGE_ENCRYPTION'})
    def test_secure(self):
        self.assertEqual(audit({'users':[{'name':'demo','mfa_enabled':True}], 'security_groups':[{'name':'g','ingress':[{'cidr':'192.0.2.0/24','port':22}]}]}), [])
    def test_ipv6(self):
        self.assertEqual(audit({'security_groups':[{'name':'g','ingress':[{'cidr':'::/0','port':3389}]}]})[0]['rule'], 'PUBLIC_ADMIN_ACCESS')
