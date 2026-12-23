# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from sentinel_intelligence import build

class SentinelTests(unittest.TestCase):
    def test_empty_is_explicit_no_data(self):
        result=build([])
        self.assertFalse(result['available'])
        self.assertEqual(result['events_considered'],0)
        self.assertEqual(result['graph']['nodes'],[])

    def test_replay_and_private_sources_excluded(self):
        events=[{'ip':'203.0.113.9','ts':1,'types':['sql_injection'],'severity':'high','replay':False,'site':'site','path':'/x'},
                {'ip':'8.8.8.8','ts':2,'types':['x'],'severity':'low','replay':True},
                {'ip':'127.0.0.1','ts':3,'types':['x'],'severity':'low','replay':False}]
        result=build(events)
        self.assertFalse(result['available'])

    def test_correlates_observed_public_source(self):
        events=[{'ip':'8.8.8.8','ts':100,'types':['directory_scan'],'severity':'medium','replay':False,'site':'example.test','path':'/.env','method':'GET','status':404}]
        result=build(events)
        self.assertTrue(result['available'])
        self.assertEqual(result['unique_public_sources'],1)
        self.assertEqual(len(result['graph']['edges']),3)
        self.assertEqual(result['related_evidence_links'],3)
        self.assertTrue(result['timeline'][0]['event_id'])
        self.assertEqual(len(result['stories']),1)
        self.assertEqual(result['stories'][0]['event_count'],1)
        self.assertEqual(result['timeline'][0]['ip'],'8.8.8.8')

    def test_multiple_events_share_observed_relationships(self):
        events=[{'ip':'8.8.8.8','ts':100,'types':['directory_scan'],'severity':'medium','replay':False,'site':'example.test','path':'/a','method':'GET','status':404},
                {'ip':'8.8.8.8','ts':110,'types':['sensitive_file_probe'],'severity':'medium','replay':False,'site':'example.test','path':'/.env','method':'GET','status':404}]
        result=build(events)
        self.assertEqual(result['events_considered'],2)
        self.assertEqual(result['behaviour'][0]['events'],2)
        self.assertEqual(result['stories'][0]['event_count'],2)
        self.assertEqual(result['graph']['edges'][0]['count'],2)

    def test_incident_context_is_not_attributed_to_log_event(self):
        inc={'source':'scan','site':'example.test','title':'Header review','severity':'Low','status':'open'}
        result=build([], incidents=[inc])
        self.assertFalse(result['available'])
        self.assertEqual(result['incident_context'][0]['title'],'Header review')
        self.assertEqual(result['events_considered'],0)

if __name__=='__main__': unittest.main()
