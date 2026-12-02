"""Unit tests of run_queries.py helpers. python3 -I -B -m unittest discover -s eval/siem/sigma-pysigma"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_queries import lucene_fields, splunk_spl  # noqa: E402


class LuceneFields(unittest.TestCase):
    def test_plain_and_grouped(self):
        q = 'eventSource:cloudtrail.amazonaws.com AND (eventName:(StopLogging OR DeleteTrail))'
        self.assertEqual(lucene_fields(q), {"eventSource", "eventName"})

    def test_escaped_dots_and_exists(self):
        q = r'userIdentity.type:Root AND _exists_:requestParameters.bucketName AND NOT gcp.audit.method_name:x\:y'
        self.assertEqual(lucene_fields(q), {"userIdentity.type", "requestParameters.bucketName", "gcp.audit.method_name"})

    def test_escaped_colon_in_field_name(self):
        self.assertEqual(lucene_fields(r'a\:b:1'), {"a:b"})


class SplunkSpl(unittest.TestCase):
    def test_search_scoped_to_index(self):
        self.assertEqual(splunk_spl("idx", 'eventName="X"'), 'search index=idx eventName="X" | fields _raw')

    def test_generating_command_left_alone(self):
        self.assertEqual(splunk_spl("idx", "| tstats count"), "| tstats count")


if __name__ == "__main__":
    unittest.main()
