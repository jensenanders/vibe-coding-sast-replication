import json
import tempfile
import unittest
from pathlib import Path

from msrpipe import analyse, config


def sarif(results):
    return {"runs": [{"tool": {"driver": {"rules": []}, "extensions": [{"rules": [
        {"id": "js/a", "properties": {"tags": ["external/cwe/cwe-079", "external/cwe/cwe-209"], "security-severity": "6.1"}},
        {"id": "js/b", "properties": {"tags": ["external/cwe/cwe-606"], "security-severity": "9.3"}}]}]},
        "results": [{"ruleId": r, "locations": [{"physicalLocation": {"artifactLocation": {"uri": u},
                                                                       "region": {"startLine": 1}}}]} for r, u in results]}]}


class Analyse(unittest.TestCase):
    def test_categories_and_unmapped(self):
        idx = {79: ["A05:2025"], 209: ["A10:2025"]}
        self.assertEqual(analyse.owasp_categories([79, 209], idx), ["A05:2025", "A10:2025"])
        self.assertEqual(analyse.owasp_categories([606], idx), [config.OWASP_UNMAPPED])
        self.assertEqual(analyse.owasp_categories([], idx), [config.OWASP_UNMAPPED])

    def test_kloc_counts_only_scanned_languages(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "cloc.json"
            p.write_text(json.dumps({"header": {}, "TypeScript": {"code": 1500}, "JSX": {"code": 200},
                                     "JSON": {"code": 9000}, "CSS": {"code": 700}, "Python": {"code": 300},
                                     "SUM": {"code": 11700}}))
            self.assertAlmostEqual(analyse.kloc(p), 2.0)

    def test_nested_takes_lowest_ranks_per_platform(self):
        rrows = [{"platform": p, "rank": k} for p in analyse.PLATFORMS for k in (7, 2, 9, 4)]
        frows = [{"platform": "lovable", "rank": k} for k in (2, 2, 9)]
        f, r = analyse.nested(frows, rrows, 2)
        self.assertEqual(sorted(x["rank"] for x in r if x["platform"] == "replit"), [2, 4])
        self.assertEqual(len(r), 2 * len(analyse.PLATFORMS))
        self.assertEqual([x["rank"] for x in f], [2, 2])

    def test_end_to_end_counts(self):
        idx = {79: ["A05:2025"], 209: ["A10:2025"]}
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d)
            for p in analyse.PLATFORMS:
                repo = raw / p / "00001"
                repo.mkdir(parents=True)
                (repo / "cloc.json").write_text(json.dumps({"TypeScript": {"code": 2000}}))
                (repo / "codeql-javascript-typescript.sarif").write_text(json.dumps(
                    sarif([("js/a", "src/x.ts"), ("js/b", "src/y.ts"), ("js/a", "tests/z.ts")])))
                (repo / "gl-sast-report.json").write_text(json.dumps({"vulnerabilities": []}))
            frows, rrows, jrows = analyse.collect_rows(raw, idx, default_ids={"js/a"})
            cat, sev, cwe, dens = analyse.summarise(frows, rrows)
        lov = {r["category"]: r for r in cat if r["platform"] == "lovable" and r["tool"] == "codeql"}
        # tests/ is dropped; js/a counts once in totals, in both A05 and A10
        self.assertEqual(rrows[0]["n_codeql"], 2)
        self.assertEqual(rrows[0]["n_codeql_default"], 1)
        self.assertEqual((lov["A05:2025"]["findings"], lov["A10:2025"]["findings"],
                          lov[config.OWASP_UNMAPPED]["findings"]), (1, 1, 1))
        self.assertEqual(lov["A05:2025"]["share_of_findings"], 0.5)
        s = {r["severity"]: r["findings"] for r in sev if r["platform"] == "lovable" and r["tool"] == "codeql"}
        self.assertEqual((s["Medium"], s["Critical"]), (1, 1))
        d = next(r for r in dens if r["platform"] == "lovable" and r["tool"] == "codeql")
        self.assertEqual((d["findings"], d["kloc"], d["pooled_per_kloc"], d["median_per_kloc"]), (2, 2.0, 1.0, 1.0))
        g = next(r for r in dens if r["platform"] == "lovable" and r["tool"] == "gitlab")
        self.assertEqual((g["findings"], g["repos_zero"]), (0, 1))



def f(path, line, cwes, cats, sev="Medium", rule="r"):
    return {"rule": rule, "path": path, "line": line, "cwes": cwes, "categories": cats, "severity": sev}


class Matching(unittest.TestCase):
    U = config.OWASP_UNMAPPED

    def test_rule_c_line_tolerance_and_type(self):
        cq = [f("a.ts", 10, [79], ["A05:2025"])]
        self.assertEqual(analyse.match_pairs(cq, [f("a.ts", 13, [20], ["A05:2025"])], "C"), [(0, 0)])  # shared category
        self.assertEqual(analyse.match_pairs(cq, [f("a.ts", 14, [79], ["A05:2025"])], "C"), [])         # 4 lines away
        self.assertEqual(analyse.match_pairs(cq, [f("b.ts", 10, [79], ["A05:2025"])], "C"), [])         # other file
        self.assertEqual(analyse.match_pairs(cq, [f("a.ts", 10, [338], ["A04:2025"])], "C"), [])        # other type

    def test_unmapped_is_not_a_shared_category(self):
        cq = [f("a.ts", 1, [606], [self.U])]
        self.assertEqual(analyse.match_pairs(cq, [f("a.ts", 1, [185], [self.U])], "C"), [])
        self.assertEqual(analyse.match_pairs(cq, [f("a.ts", 1, [606], [self.U])], "C"), [(0, 0)])     # shared CWE

    def test_rules_a_and_e(self):
        cq = [f("a.ts", 10, [79], ["A05:2025"])]
        gl = [f("a.ts", 10, [20], ["A05:2025"])]
        self.assertEqual(analyse.match_pairs(cq, gl, "A"), [])                                          # A needs the CWE
        self.assertEqual(analyse.match_pairs(cq, [f("a.ts", 500, [20], ["A05:2025"])], "E"), [(0, 0)])

    def test_one_to_one_closest_first(self):
        cq = [f("a.ts", 10, [79], ["A05:2025"]), f("a.ts", 12, [79], ["A05:2025"])]
        gl = [f("a.ts", 12, [79], ["A05:2025"])]
        self.assertEqual(analyse.match_pairs(cq, gl, "C"), [(1, 0)])

    def test_merge(self):
        m = analyse.merge(f("a.ts", 10, [79], ["A05:2025"], "Medium", "cq"),
                          f("a.ts", 11, [79, 606], ["A05:2025", self.U], "High", "gl"))
        self.assertEqual((m["rule"], m["line"], m["cwes"], m["categories"], m["severity"]),
                         ("cq|gl", 10, [79, 606], ["A05:2025"], "High"))

    def test_combined_and_jaccard_end_to_end(self):
        idx = {79: ["A05:2025"]}
        cq = {"runs": [{"tool": {"driver": {"rules": [{"id": "js/xss", "properties": {
            "tags": ["external/cwe/cwe-079"], "security-severity": "6.1"}}]}},
            "results": [{"ruleId": "js/xss", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "src/a.ts"}, "region": {"startLine": l}}}]} for l in (5, 50)]}]}
        gl = {"vulnerabilities": [{"location": {"file": "src/a.ts", "start_line": 7}, "severity": "High",
                                   "identifiers": [{"type": "cwe", "value": "79"}]}]}
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d)
            for p in analyse.PLATFORMS:
                repo = raw / p / "00001"
                repo.mkdir(parents=True)
                (repo / "cloc.json").write_text(json.dumps({"TypeScript": {"code": 1000}}))
                (repo / "codeql-javascript-typescript.sarif").write_text(json.dumps(cq))
                (repo / "gl-sast-report.json").write_text(json.dumps(gl))
            frows, rrows, jrows = analyse.collect_rows(raw, idx, default_ids=set())
        self.assertEqual((rrows[0]["n_codeql"], rrows[0]["n_gitlab"], rrows[0]["n_combined"]), (2, 1, 2))
        jc = analyse.jaccard_summary(jrows)
        c = next(r for r in jc if r["platform"] == "lovable" and r["rule"] == "C")
        self.assertEqual((c["matched"], c["union"], c["jaccard_pooled"]), (1, 2, 0.5))
        sev = sorted(r["severity"] for r in frows if r["platform"] == "lovable" and r["tool"] == "combined")
        self.assertEqual(sev, ["High", "Medium"])


if __name__ == "__main__":
    unittest.main()


class Breakdown(unittest.TestCase):
    """RQ2 by severity and OWASP category (F4)."""

    def setUp(self):
        self.frows = [
            {"platform": "lovable", "rank": 1, "tool": "combined", "severity": "High", "categories": "A01:2025;A05:2025"},
            {"platform": "lovable", "rank": 1, "tool": "combined", "severity": "Medium", "categories": "A05:2025"},
            {"platform": "lovable", "rank": 2, "tool": "combined", "severity": "High", "categories": config.OWASP_UNMAPPED},
        ]
        self.rrows = [{"platform": "lovable", "rank": 1, "kloc": 2.0}, {"platform": "lovable", "rank": 2, "kloc": 1.0}]

    def test_counts_include_zeros_and_all_categories(self):
        b = analyse.breakdown_counts(self.frows, self.rrows)
        get = {(r["rank"], r["tool"], r["dimension"], r["level"]): r["findings"] for r in b}
        self.assertEqual(get[(1, "combined", "category", "A05:2025")], 2)   # counted in each category
        self.assertEqual(get[(1, "combined", "category", "A01:2025")], 1)
        self.assertEqual(get[(2, "combined", "category", "A05:2025")], 0)   # zero row exists
        self.assertEqual(get[(1, "combined", "severity", "High")], 1)
        self.assertEqual(get[(2, "gitlab", "severity", "High")], 0)
        levels = len(analyse.SEVERITIES) + len(config.OWASP_2025) + 1
        self.assertEqual(len(b), 2 * len(analyse.TOOLS) * levels)

    def test_density_breakdown(self):
        d = analyse.density_breakdown(analyse.breakdown_counts(self.frows, self.rrows), self.rrows)
        high = next(r for r in d if r["platform"] == "lovable" and r["tool"] == "combined" and r["level"] == "High")
        # repo 1: 1 / 2.0 = 0.5, repo 2: 1 / 1.0 = 1.0; pooled 2 / 3.0
        self.assertEqual((high["findings"], high["median_per_kloc"], high["pooled_per_kloc"], high["repos_with"]),
                         (2, 0.75, 0.6667, 2))
        a05 = next(r for r in d if r["platform"] == "lovable" and r["tool"] == "combined" and r["level"] == "A05:2025")
        self.assertEqual((a05["findings"], a05["median_per_kloc"], a05["repos_with"]), (2, 0.5, 1))


class TypeOverlap(unittest.TestCase):
    """F5 (2026-11-26): share of each tool's findings whose CWE / type the other tool also reports."""
    def setUp(self):
        u = config.OWASP_UNMAPPED
        self.frows = [
            {"platform": "lovable", "tool": "codeql", "cwes": "79", "categories": "A05:2025"},
            {"platform": "lovable", "tool": "codeql", "cwes": "918", "categories": "A01:2025"},
            {"platform": "lovable", "tool": "codeql", "cwes": "1004", "categories": u},
            {"platform": "lovable", "tool": "gitlab", "cwes": "79;116", "categories": "A05:2025"},
            {"platform": "lovable", "tool": "gitlab", "cwes": "338", "categories": "A04:2025"},
            {"platform": "lovable", "tool": "gitlab", "cwes": "", "categories": u},
            {"platform": "replit", "tool": "gitlab", "cwes": "918", "categories": "A01:2025"},   # other platform
            {"platform": "lovable", "tool": "combined", "cwes": "918", "categories": "A01:2025"},  # ignored
        ]

    def test_per_platform(self):
        get = {(r["platform"], r["tool"]): r for r in analyse.type_overlap(self.frows)}
        cq, gl = get[("lovable", "codeql")], get[("lovable", "gitlab")]
        # CodeQL: 79 shared; 918 only in Replit's GitLab findings; 1004 unmapped -> 1 of 3
        self.assertEqual((cq["findings"], cq["findings_cwe_shared"], cq["findings_type_shared"]), (3, 1, 1))
        self.assertEqual((cq["distinct_cwes"], cq["distinct_cwes_shared"]), (3, 1))
        # GitLab: 79;116 shared; 338 not; no CWE not -> 1 of 3, one without CWE
        self.assertEqual((gl["findings"], gl["findings_cwe_shared"], gl["findings_without_cwe"]), (3, 1, 1))
        self.assertEqual(gl["share_cwe_shared"], 0.3333)

    def test_type_uses_category_and_pooled_platforms(self):
        frows = self.frows + [{"platform": "lovable", "tool": "gitlab", "cwes": "22", "categories": "A01:2025"}]
        get = {(r["platform"], r["tool"]): r for r in analyse.type_overlap(frows)}
        cq = get[("lovable", "codeql")]
        self.assertEqual((cq["findings_cwe_shared"], cq["findings_type_shared"]), (1, 2))   # 918 shares A01
        allcq = get[("all", "codeql")]
        self.assertEqual(allcq["findings_cwe_shared"], 2)   # pooled: 918 is in Replit's GitLab findings
        self.assertEqual(get[("replit", "codeql")]["share_cwe_shared"], "")   # no findings


class CodeqlFlowKinds(unittest.TestCase):
    """F5 (2026-11-26): CodeQL findings by query kind and codeFlows."""
    def test_counts(self):
        def res(rule, uri, flow):
            r = {"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}
            return {**r, "codeFlows": [{"threadFlows": []}]} if flow else r
        sarif = {"runs": [{"tool": {"driver": {"rules": []}, "extensions": [{"rules": [
            {"id": "js/xss", "properties": {"kind": "path-problem"}},
            {"id": "js/url", "properties": {"kind": "problem"}}]}]},
            "results": [res("js/xss", "src/a.ts", True), res("js/xss", "src/b.ts", False),
                        res("js/url", "src/c.ts", False), res("js/xss", "test/a.ts", True)]}]}
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for p in analyse.PLATFORMS:
                (root / p / "1").mkdir(parents=True)
            (root / "lovable" / "1" / "codeql-javascript-typescript.sarif").write_text(json.dumps(sarif))
            got = {r["platform"]: r for r in analyse.codeql_flow_kinds(root)}
        lov = got["lovable"]   # test/a.ts dropped as in owasp.findings
        self.assertEqual((lov["findings"], lov["kind_path_problem"], lov["kind_problem"], lov["kind_other"],
                          lov["with_codeflows"]), (3, 2, 1, 0, 1))
        self.assertEqual((lov["share_path_problem"], lov["share_with_codeflows"]), (0.6667, 0.3333))
        self.assertEqual(got["all"]["findings"], 3)
        self.assertEqual(got["replit"]["share_path_problem"], "")


class LocationShare(unittest.TestCase):
    """F6 (2026-11-29): share of findings in server-side files, with the screening's backend rule."""
    def test_counts_with_backend_rule(self):
        paths = ["server/index.ts",                 # backend dir in the root
                 "supabase/functions/send/index.ts",  # backend dir in the root
                 "src/lib/db.server.ts",            # *.server.<ext> anywhere
                 "src/App.tsx",                     # client
                 "server/View.tsx",                 # .tsx is not in BACKEND_EXT
                 "server/node_modules/x/a.js",      # SKIP_DIRS
                 "web/server/index.ts"]             # backend dir not in the root
        frows = [{"platform": "lovable", "tool": "combined", "path": p} for p in paths]
        frows += [{"platform": "replit", "tool": "gitlab", "path": "api/a.py"}]
        got = {(r["platform"], r["tool"]): r for r in analyse.location_share(frows)}
        lov = got[("lovable", "combined")]
        self.assertEqual((lov["findings"], lov["server_side"], lov["other"], lov["share_server_side"]),
                         (7, 3, 4, 0.4286))
        self.assertEqual(got[("replit", "gitlab")]["share_server_side"], 1.0)
        self.assertEqual((got[("all", "combined")]["findings"], got[("all", "gitlab")]["server_side"]), (7, 1))
        self.assertEqual(got[("boltnew", "codeql")]["share_server_side"], "")
        self.assertEqual(len(got), (len(analyse.PLATFORMS) + 1) * len(analyse.TOOLS))
