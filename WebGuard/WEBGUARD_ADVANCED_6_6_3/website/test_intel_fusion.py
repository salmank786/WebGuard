# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import intel_fusion as f

HEAD = "# URLhaus Database Dump\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
ROW = '"{0}","2026-12-17 10:00:00","http://h{0}.example/x","online","","malware_download","t","https://urlhaus.abuse.ch/url/{0}/","r"\n'

class Reply:
    def __init__(self, data=None, text=""): self.data, self.text = data, text
    def json(self): return self.data

def fake(url):
    if "urlhaus" in url: return Reply(text=HEAD + "".join(ROW.format(i) for i in range(8000)))
    if "feodo" in url: return Reply([{"ip_address": "8.8.8.8"}])
    return Reply({"vulnerabilities": [{"cveID": f"CVE-2026-{i:05d}"} for i in range(1500)]})

def test_commented_header_parses_and_cves_survive_cap(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "testkey12345")
    monkeypatch.setattr(f, "_get", fake)
    data = f.collect()
    assert data["types"] == {"IPv4": 1, "URL": 8000, "CVE": 1500}
    assert sum(r["type"] == "CVE" for r in data["records"]) == 1500
    assert sum(r["type"] == "URL" for r in data["records"]) == 2000

def test_missing_key_is_reported(monkeypatch):
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    monkeypatch.setattr(f, "_get", fake)
    feed = f.collect()["feeds"][1]
    assert feed["status"] == "error" and "URLHAUS_AUTH_KEY" in feed["error"]
