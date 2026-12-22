import unittest
from collector.watch import summarize
class CollectorTest(unittest.TestCase):
    def test_redaction(self):
        lines=["Failed password for alex from 192.0.2.7"]*5+["Accepted publickey for alex from 192.0.2.7"]
        data=summarize(lines)
        self.assertTrue(data["success"])
        self.assertEqual(data["peak"],5)
        self.assertNotIn("192.0.2.7",str(data))
        self.assertNotIn("alex",str(data))

    def test_separate_sources(self):
        self.assertFalse(summarize(["Failed password from 192.0.2.7"]*6+["Accepted password from 192.0.2.8"])["success"])
