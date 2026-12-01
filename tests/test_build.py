import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import build  # noqa: E402
import wpvuln  # noqa: E402

WF_UUID = "08b75cac-7b1d-4bed-a1b7-bd1e872f2b4f"


def wordfence_no_cve():
    no_cve = {}
    e = no_cve.setdefault(WF_UUID, build.new_entry())
    e["title"] = "Fatal Error Notify <= 1.5.2 - Cross-Site Request Forgery"
    e["wordfence_id"] = WF_UUID
    build.add_package(e, "plugin", "fatal-error-notify", "Fatal Error Notify",
                      ["<= 1.5.2"], "wordfence", fixed=["1.5.3"])
    return no_cve


class MergeWpvuln(unittest.TestCase):
    def merge(self, vuln, key="plugin/fatal-error-notify"):
        cve_map, no_cve = {}, wordfence_no_cve()
        build.merge_wpvuln({key: {"name": "Fatal Error Notify", "vulns": [vuln]}},
                           cve_map, no_cve)
        return cve_map, no_cve

    def test_matched_by_wordfence_title(self):
        _, no_cve = self.merge({"id": "abc", "range": "<= 1.5.2", "wf_titles": [
            "Fatal Error Notify &lt;= 1.5.2 -  Cross-Site Request Forgery"]})
        self.assertEqual(list(no_cve), [WF_UUID])
        self.assertIn("wpvulnerability", no_cve[WF_UUID]["sources"])
        self.assertEqual(no_cve[WF_UUID]["wpvulnerability_id"], "abc")

    def test_matched_by_wordfence_id(self):
        _, no_cve = self.merge({"id": "abc", "wf_ids": [WF_UUID]})
        self.assertEqual(list(no_cve), [WF_UUID])

    def test_title_match_requires_same_package(self):
        _, no_cve = self.merge({"id": "abc", "wf_titles": [
            "Fatal Error Notify <= 1.5.2 - Cross-Site Request Forgery"]}, key="plugin/other")
        self.assertEqual(sorted(no_cve), [WF_UUID, "WPV-abc"])

    def test_unmatched_kept_separately(self):
        _, no_cve = self.merge({"id": "abc", "title": "Something else"})
        self.assertEqual(sorted(no_cve), [WF_UUID, "WPV-abc"])

    def test_cve_goes_to_cve_map(self):
        cve_map, no_cve = self.merge({"id": "abc", "cves": ["CVE-2024-1"], "wf_ids": [WF_UUID]})
        self.assertEqual(list(cve_map), ["CVE-2024-1"])
        self.assertEqual(list(no_cve), [WF_UUID])


class Normalize(unittest.TestCase):
    def test_wordfence_sources(self):
        payload = {"data": {"name": "P", "vulnerability": [{
            "uuid": "u1", "name": "P <= 1",
            "operator": {"max_version": "1", "max_operator": "le", "unfixed": "0", "closed": "0"},
            "source": [
                {"id": "CVE-2024-1", "date": "2024-01-02"},
                {"id": "x", "name": "P &lt;= 1 - XSS",
                 "link": "https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/p/p-1-xss"},
                {"id": "y", "name": "P <= 1 - XSS",
                 "link": f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{WF_UUID}"},
            ]}]}}
        name, vulns = wpvuln.normalize(payload)
        self.assertEqual(name, "P")
        self.assertEqual(vulns, [{"id": "u1", "title": "P <= 1", "cves": ["CVE-2024-1"],
                                  "date": "2024-01-02", "range": "<= 1",
                                  "wf_ids": [WF_UUID], "wf_titles": ["P <= 1 - XSS"]}])


class Prune(unittest.TestCase):
    def test_removes_unknown_keys(self):
        cache = {f"plugin/p{i}": {} for i in range(20)} | {"core/wordpress": {}}
        checked = {f"plugin/p{i}": "2026-01-01" for i in range(20)} | {"core/6.0": "2026-01-01"}
        keys = {f"plugin/p{i}" for i in range(19)} | {"core/6.0"}
        wpvuln.prune(cache, checked, keys)
        self.assertNotIn("plugin/p19", cache)
        self.assertNotIn("plugin/p19", checked)
        self.assertIn("core/wordpress", cache)

    def test_keeps_core_when_version_list_missing(self):
        cache = {f"plugin/p{i}": {} for i in range(20)} | {"core/wordpress": {}}
        checked = {"core/6.0": "2026-01-01"}
        wpvuln.prune(cache, checked, set(cache) - {"core/wordpress"})
        self.assertIn("core/6.0", checked)
        self.assertIn("core/wordpress", cache)

    def test_skipped_when_too_many_removals(self):
        cache = {f"plugin/p{i}": {} for i in range(10)}
        checked = dict.fromkeys(cache, "2026-01-01")
        self.assertEqual(wpvuln.prune(cache, checked, {"plugin/p0"}), 0)
        self.assertEqual(len(cache), 10)


class CheckShrink(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        build.dump({f"CVE-2024-{i}": {} for i in range(100)},
                   os.path.join(self.tmp.name, "cve", "2024.json"))

    def test_count_entries(self):
        self.assertEqual(build.count_entries(os.path.join(self.tmp.name, "cve")), 100)

    def test_small_drop_accepted(self):
        build.check_shrink(self.tmp.name, {"cve": 95})

    def test_large_drop_rejected(self):
        with mock.patch.dict(os.environ, {"ALLOW_SHRINK": "0"}):
            with self.assertRaises(SystemExit):
                build.check_shrink(self.tmp.name, {"cve": 50})

    def test_large_drop_allowed_explicitly(self):
        with mock.patch.dict(os.environ, {"ALLOW_SHRINK": "1"}):
            build.check_shrink(self.tmp.name, {"cve": 50})

    def test_first_run(self):
        build.check_shrink(self.tmp.name, {"slugs": 1})


if __name__ == "__main__":
    unittest.main()
