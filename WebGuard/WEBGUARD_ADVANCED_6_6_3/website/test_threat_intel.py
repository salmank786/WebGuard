# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import json, os, tempfile, unittest, types
import threat_intel as T

FEODO = json.dumps([
    {"ip_address": "45.1.2.3", "port": 443, "status": "online", "hostname": None, "as_number": 1, "as_name": "X", "country": "DE",
     "first_seen": "2026-01-01", "last_online": "2026-11-20", "malware": "QakBot"},
    {"ip_address": "5.6.7.8", "port": 8080, "status": "offline", "country": "us", "malware": "<script>alert(1)</script>"},
    {"ip_address": "9.9.9.9", "country": None, "malware": "Emotet"},          # no country: dropped
    {"country": "FR", "malware": "Dridex"},                                      # no ip: dropped
])
IPS = "# comment\n8.8.8.8\n8.8.8.8\n10.0.0.1\n192.168.1.1\nnot-an-ip\n127.0.0.1\n1.1.1.1  # trailing\n2606:4700::1111\n\n"


class T1(unittest.TestCase):
    def test_parse_feodo(self):
        r = T.parse_feodo(FEODO)
        self.assertEqual([x["ip"] for x in r], ["45.1.2.3", "5.6.7.8"])
        self.assertEqual(r[1]["cc"], "US")                       # normalised to upper case
        self.assertEqual(T.parse_feodo(json.dumps({"blocklist": json.loads(FEODO)}))[0]["category"], "QakBot")

    def test_parse_ip_list_drops_private_junk_and_duplicates(self):
        self.assertEqual(T.parse_ip_list(IPS), ["8.8.8.8", "1.1.1.1", "2606:4700::1111"])

    def test_geolocate_batches_by_100_and_respects_limit(self):
        calls = []
        def fake_post(url, batch):
            calls.append(list(batch))
            return [{"status": "success", "query": ip, "countryCode": "NL", "lat": 52.0, "lon": 5.0} for ip in batch[:-1]] + \
                   [{"status": "fail", "query": batch[-1]}]
        ips = [f"8.8.{i // 250}.{i % 250 + 1}" for i in range(230)]
        geo = T.geolocate(ips, fake_post, limit=150, pause=0)
        self.assertEqual([len(c) for c in calls], [100, 50])
        self.assertEqual(len(geo), 148)                           # one failure per batch
        self.assertNotIn(calls[0][-1], geo)

    def test_aggregate_and_figure(self):
        recs = T.demo_records()
        per = T.aggregate(recs)
        self.assertEqual(sum(sum(c.values()) for c in per.values()), len(recs))
        fig = T.build_figure(recs)
        kinds = {t.type for t in fig.data}
        self.assertTrue({"choropleth", "scattergeo", "bar"} <= kinds)

    def test_html_output_escapes_hostile_feed_text(self):
        recs = T.parse_feodo(FEODO)
        fig = T.build_figure(recs)
        path = os.path.join(tempfile.mkdtemp(), "m.html")
        T.write_html(fig, path, refresh=300)
        page = open(path, encoding="utf-8").read()
        self.assertIn('http-equiv="refresh" content="300"', page)
        self.assertNotIn("<script>alert(1)</script>", page)       # feed text must not be injected as markup
        self.assertIn("&lt;script&gt;alert(1)", page)             # present only in its HTML-escaped form

    def test_collect_survives_feed_failures_and_reports_them(self):
        args = types.SimpleNamespace(no_blocklist_de=False, geolocate=5)
        def get(url):
            if "feodo" in url: raise OSError("boom")
            return "8.8.8.8\n1.1.1.1\n"
        post = lambda u, b: [{"status": "success", "query": ip, "countryCode": "US", "lat": 1, "lon": 2} for ip in b]
        recs, notes = T.collect(args, get, post)
        self.assertEqual(len(recs), 2); self.assertEqual(len(notes), 1); self.assertIn("Feodo", notes[0])

    def test_cli_demo_and_refresh_floor(self):
        out = os.path.join(tempfile.mkdtemp(), "x.html")
        T.main(["--demo", "--out", out, "--json", out + ".json"])
        self.assertGreater(os.path.getsize(out), 1000); self.assertEqual(len(json.load(open(out + ".json"))), 680)
        with self.assertRaises(SystemExit): T.main(["--demo", "--refresh", "10"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
