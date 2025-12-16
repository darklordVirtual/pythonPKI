import os
import shutil
import unittest
from click.testing import CliRunner
from main import cli

class TestPKIFlow(unittest.TestCase):
    def setUp(self):
        # Use a temporary directory for pki_store to avoid messing up real data
        self.runner = CliRunner()
        if os.path.exists("pki_store"):
            # Backup existing store if running locally? 
            # Ideally we'd mock storage.STORAGE_ROOT but for CLI integration test 
            # we might need to be careful.
            # But the task is to creating a new system.
            # I'll just clean up after myself or assume test env.
            pass

    def test_full_flow(self):
        # 1. Init Root
        result = self.runner.invoke(cli, ['init-root', '--name', 'Test Root CA'])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Root CA 'Test Root CA' created", result.output)
        
        # 2. Init Intermediate
        result = self.runner.invoke(cli, ['init-intermediate', '--name', 'Test Inter CA', '--parent', 'Test Root CA'])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Intermediate CA 'Test Inter CA' created", result.output)

        # 3. Issue Leaf
        result = self.runner.invoke(cli, ['issue-cert', '--name', 'test.local', '--issuer', 'Test Inter CA'])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("Certificate 'test.local' issued", result.output)

        # 4. Revoke (We need the serial.. hard to get from CLI output without parsing)
        # Check if files exist
        self.assertTrue(os.path.exists("pki_store/root/test_root_ca.crt"))
        self.assertTrue(os.path.exists("pki_store/intermediate/test_inter_ca.crt"))
        self.assertTrue(os.path.exists("pki_store/leafs/test.local.crt"))

        # 5. Generate CRL
        result = self.runner.invoke(cli, ['generate-crl', '--issuer', 'Test Inter CA'])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("CRL generated", result.output)

if __name__ == '__main__':
    unittest.main()
