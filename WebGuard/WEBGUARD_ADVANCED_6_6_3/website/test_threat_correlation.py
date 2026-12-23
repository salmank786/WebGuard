# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from threat_correlation import correlate_targets

class CorrelationTests(unittest.TestCase):
    def test_exact_public_ip_match(self):
        targets=[{'id':1,'url':'https://example.test','dns':['8.8.8.8'],'state':'ok'}]
        feeds=[{'ip':'8.8.8.8','source':'Test feed','category':'C2','cc':'US'}]
        result=correlate_targets(targets,feeds)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['ip'],'8.8.8.8')
        self.assertIn('does not establish compromise',result[0]['interpretation'])

    def test_no_match(self):
        self.assertEqual(correlate_targets([{'dns':['1.1.1.1']}],[{'ip':'8.8.8.8'}]),[])

    def test_private_and_invalid_feed_ips_ignored(self):
        targets=[{'dns':['127.0.0.1','8.8.8.8']}]
        feeds=[{'ip':'127.0.0.1'},{'ip':'not-an-ip'},{'ip':'8.8.8.8'}]
        self.assertEqual(len(correlate_targets(targets,feeds)),1)

    def test_invalid_target_ip_ignored(self):
        self.assertEqual(correlate_targets([{'dns':['bad-ip']}],[{'ip':'bad-ip'}]),[])

if __name__ == '__main__': unittest.main()
