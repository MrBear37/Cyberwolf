import unittest

from cyberwolf.modules.service_fingerprinting import fingerprint_banner


class TestServiceFingerprinting(unittest.TestCase):

    def test_openssh_banner(self):
        result = fingerprint_banner("SSH-2.0-OpenSSH_9.6")

        self.assertEqual(result["service"], "SSH")
        self.assertEqual(result["product"], "OpenSSH")
        self.assertEqual(result["version"], "9.6")

    def test_dropbear_banner(self):
        result = fingerprint_banner("SSH-2.0-dropbear_2022.83")

        self.assertEqual(result["service"], "SSH")
        self.assertEqual(result["product"], "Dropbear")
        self.assertEqual(result["version"], "2022.83")

    def test_ftp_banner(self):
        result = fingerprint_banner("220 ProFTPD 1.3.8 Server")

        self.assertEqual(result["service"], "FTP")
        self.assertEqual(result["product"], "ProFTPD")
        self.assertEqual(result["version"], "1.3.8")

    def test_smtp_banner(self):
        result = fingerprint_banner("220 mail.example ESMTP Postfix")

        self.assertEqual(result["service"], "SMTP")
        self.assertEqual(result["product"], "Postfix")
        self.assertEqual(result["version"], "UNKNOWN")

    def test_unknown_banner(self):
        result = fingerprint_banner("Welcome to the server")

        self.assertEqual(result["service"], "UNKNOWN")
        self.assertEqual(result["product"], "UNKNOWN")
        self.assertEqual(result["version"], "UNKNOWN")

    def test_empty_banner(self):
        result = fingerprint_banner("")

        self.assertEqual(result["service"], "UNKNOWN")
        self.assertEqual(result["product"], "UNKNOWN")
        self.assertEqual(result["version"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
