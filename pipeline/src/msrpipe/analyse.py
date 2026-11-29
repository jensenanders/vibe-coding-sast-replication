"""Step `analyse`: RQ1 (type, severity, OWASP category) and RQ2 (findings per KLOC), per tool.

RQ2 is also broken down by severity and OWASP Top 10:2025 category (supervisor feedback F4,
added 2026-11-25): repos_breakdown.csv (counts per repo and level) and rq2_density_breakdown.csv.
Where the findings are located (server-side files or not, supervisor feedback F6, added 2026-11-29):
location_share.csv, with the screening's backend rule (screen.backend_files).

Rules decided 2026-11-02 (docs/beslutningslog.md):
  - CodeQL: security-extended is the main result; the default (code-scanning) suite is
    reported as a subset, by rule id ("codeql_default").
  - CodeQL findings in spec/test/tests/tmp dirs are dropped (owasp.findings).
  - A finding counts once in totals and appears in every OWASP 2025 category its CWEs are
    listed under; findings on no list go to OWASP_UNMAPPED.
  - KLOC = cloc code lines in KLOC_LANGS.
  - "combined" is the project plan's primary count: CodeQL (security-extended) and GitLab,
    deduplicated with match rule MATCH_MAIN; a matched pair counts once, with the union of
    both findings' CWEs and categories and the higher severity of the two.
  - Jaccard J = matched / (codeql + gitlab - matched), per platform (pooled) and per repo,
    for every rule in MATCH_RULES.
Output per finding keeps path and line and stays in /data.
"""

import csv
import json
import statistics
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from . import config, screen
from .owasp import findings, in_test_dir

PLATFORMS = ["lovable", "replit", "boltnew"]
TOOLS = ["combined", "codeql", "codeql_default", "gitlab"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info", "None", "Unknown"]


def load_lists(path):
    idx = defaultdict(list)
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            idx[int(r["cwe"])].append(r["category"])
    return dict(idx)


def owasp_categories(cwes, idx):
    cats = sorted({c for cwe in cwes for c in idx.get(cwe, [])})
    return cats or [config.OWASP_UNMAPPED]


def codeql_default_ids(cache):
    """Rule ids (@id) of the queries in the default suites, read from the pinned CodeQL image."""
    if cache.exists():
        return set(json.loads(cache.read_text())["ids"])
    ids = set()
    for suite in config.CODEQL_DEFAULT_SUITES.values():
        script = f"codeql resolve queries {suite} 2>/dev/null | while read f; do grep -m1 '@id' \"$f\"; done"
        out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                              config.CODEQL_IMAGE, "-c", script], capture_output=True, text=True, check=True).stdout
        ids |= {l.split("@id", 1)[1].strip() for l in out.splitlines() if "@id" in l}
    cache.write_text(json.dumps({"image": config.CODEQL_IMAGE, "suites": config.CODEQL_DEFAULT_SUITES,
                                 "ids": sorted(ids)}, indent=2))
    return ids


def kloc(cloc_json):
    data = json.loads(cloc_json.read_text())
    return sum(data.get(lang, {}).get("code", 0) for lang in config.KLOC_LANGS) / 1000


def quartiles(xs):
    if len(xs) < 2:
        return (xs[0], xs[0], xs[0]) if xs else (None, None, None)
    q1, q2, q3 = statistics.quantiles(xs, n=4, method="inclusive")
    return q1, q2, q3


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def same_type(a, b, mode):
    wa, wb = set(a["cwes"]), set(b["cwes"])
    if mode == "cwe":
        return bool(wa & wb)
    ca, cb = set(a["categories"]) - {config.OWASP_UNMAPPED}, set(b["categories"]) - {config.OWASP_UNMAPPED}
    return bool(ca & cb) or bool(wa & wb)


def match_pairs(cq, gl, rule):
    """Greedy one-to-one matching of CodeQL and GitLab findings, closest lines first.
    -> [(i, j)] indexes into cq and gl. Ties are broken by index, so the result is deterministic."""
    tol, mode = config.MATCH_RULES[rule]
    cand = []
    for i, a in enumerate(cq):
        for j, b in enumerate(gl):
            if a["path"] != b["path"] or a["line"] is None or b["line"] is None:
                continue
            d = abs(a["line"] - b["line"])
            if (tol is None or d <= tol) and same_type(a, b, mode):
                cand.append((d, i, j))
    used_i, used_j, pairs = set(), set(), []
    for d, i, j in sorted(cand):
        if i not in used_i and j not in used_j:
            used_i.add(i)
            used_j.add(j)
            pairs.append((i, j))
    return pairs


def merge(a, b):
    """One combined finding from a matched CodeQL (a) and GitLab (b) pair."""
    cats = sorted(set(a["categories"]) | set(b["categories"]))
    if len(cats) > 1:
        cats = [c for c in cats if c != config.OWASP_UNMAPPED]
    sev = min(a["severity"], b["severity"], key=SEVERITIES.index)   # SEVERITIES is highest first
    return {"rule": f'{a["rule"]}|{b["rule"]}', "path": a["path"], "line": a["line"],
            "cwes": sorted(set(a["cwes"]) | set(b["cwes"])), "categories": cats, "severity": sev}


def collect_rows(raw_root, idx, default_ids):
    """-> (finding rows, repo rows, jaccard repo rows). codeql_default is a subset of codeql;
    combined is codeql + gitlab, deduplicated with MATCH_MAIN."""
    frows, rrows, jrows = [], [], []
    for p in PLATFORMS:
        for repo in sorted((raw_root / p).iterdir()):
            rank = int(repo.name)
            per = defaultdict(list)
            for tool, f in findings(repo):
                f = {**f, "categories": owasp_categories(f["cwes"], idx)}
                per[tool].append(f)
                if tool == "codeql" and f["rule"] in default_ids:
                    per["codeql_default"].append(f)
            cq, gl = per["codeql"], per["gitlab"]
            for rule in config.MATCH_RULES:
                m = len(match_pairs(cq, gl, rule))
                union = len(cq) + len(gl) - m
                jrows.append({"platform": p, "rank": rank, "rule": rule, "codeql": len(cq), "gitlab": len(gl),
                              "matched": m, "union": union, "jaccard": round(m / union, 4) if union else ""})
            pairs = match_pairs(cq, gl, config.MATCH_MAIN)
            mi, mj = {i for i, _ in pairs}, {j for _, j in pairs}
            per["combined"] = ([merge(cq[i], gl[j]) for i, j in pairs]
                               + [f for i, f in enumerate(cq) if i not in mi]
                               + [f for j, f in enumerate(gl) if j not in mj])
            for t in TOOLS:
                for f in per[t]:
                    frows.append({"platform": p, "rank": rank, "tool": t, "rule": f["rule"],
                                  "path": f["path"], "line": f["line"],
                                  "cwes": ";".join(map(str, f["cwes"])), "categories": ";".join(f["categories"]),
                                  "severity": f["severity"]})
            k = kloc(repo / "cloc.json")
            rrows.append({"platform": p, "rank": rank, "kloc": round(k, 3),
                          **{f"n_{t}": len(per[t]) for t in TOOLS},
                          **{f"density_{t}": round(len(per[t]) / k, 4) if k else "" for t in TOOLS}})
    return frows, rrows, jrows


def jaccard_summary(jrows):
    out = []
    for p in PLATFORMS:
        for rule in config.MATCH_RULES:
            rows = [r for r in jrows if r["platform"] == p and r["rule"] == rule]
            cq, gl, m = (sum(r[k] for r in rows) for k in ("codeql", "gitlab", "matched"))
            per_repo = sorted(r["jaccard"] for r in rows if r["jaccard"] != "")
            q1, med, q3 = quartiles(per_repo)
            out.append({"platform": p, "rule": rule, "main": rule == config.MATCH_MAIN, "codeql": cq, "gitlab": gl,
                        "matched": m, "union": cq + gl - m, "jaccard_pooled": round(m / (cq + gl - m), 4),
                        "repos": len(per_repo), "jaccard_median": round(med, 4), "q1": round(q1, 4), "q3": round(q3, 4),
                        "repos_jaccard_zero": sum(x == 0 for x in per_repo)})
    return out


def summarise(frows, rrows):
    by = defaultdict(list)
    for r in frows:
        by[(r["platform"], r["tool"])].append(r)
    n_repos = Counter(r["platform"] for r in rrows)
    cat_rows, sev_rows, cwe_rows, dens_rows = [], [], [], []
    for p in PLATFORMS:
        for t in TOOLS:
            rows = by[(p, t)]
            total = len(rows)
            cats, cat_repos, sev, cwe = Counter(), defaultdict(set), Counter(), Counter()
            for r in rows:
                for c in r["categories"].split(";"):
                    cats[c] += 1
                    cat_repos[c].add(r["rank"])
                sev[r["severity"]] += 1
                cwe[r["cwes"] or "(none)"] += 1
            for c in [*config.OWASP_2025, config.OWASP_UNMAPPED]:
                cat_rows.append({"platform": p, "tool": t, "category": c, "findings": cats[c],
                                 "share_of_findings": round(cats[c] / total, 4) if total else "",
                                 "repos": len(cat_repos[c]), "share_of_repos": round(len(cat_repos[c]) / n_repos[p], 4)})
            for s in SEVERITIES:
                sev_rows.append({"platform": p, "tool": t, "severity": s, "findings": sev[s],
                                 "share": round(sev[s] / total, 4) if total else ""})
            for c, k in sorted(cwe.items(), key=lambda x: (-x[1], x[0])):
                cwe_rows.append({"platform": p, "tool": t, "cwes": c, "findings": k})
            repos = [r for r in rrows if r["platform"] == p]
            d = sorted(r[f"density_{t}"] for r in repos if r[f"density_{t}"] != "")
            q1, med, q3 = quartiles(d)
            total_kloc = sum(r["kloc"] for r in repos)
            dens_rows.append({"platform": p, "tool": t, "repos": len(repos), "findings": total,
                              "kloc": round(total_kloc, 1),
                              "pooled_per_kloc": round(total / total_kloc, 4) if total_kloc else "",
                              "median_per_kloc": round(med, 4), "q1": round(q1, 4), "q3": round(q3, 4),
                              "mean_per_kloc": round(statistics.mean(d), 4),
                              "repos_zero": sum(r[f"n_{t}"] == 0 for r in repos)})
    return cat_rows, sev_rows, cwe_rows, dens_rows


def breakdown_levels():
    return {"severity": SEVERITIES, "category": [*config.OWASP_2025, config.OWASP_UNMAPPED]}


def breakdown_counts(frows, rrows):
    """RQ2 sub-categories (supervisor feedback F4, 2026-11-25): per repository, tool and level, the
    number of findings per severity and per OWASP Top 10:2025 category. A finding counts in every
    category it maps to, as in rq1_category. Every repository gets a row for every level (n = 0 if
    none), so medians and quartiles include repositories without findings at that level."""
    n = Counter()
    for r in frows:
        n[(r["platform"], r["rank"], r["tool"], "severity", r["severity"])] += 1
        for c in r["categories"].split(";"):
            n[(r["platform"], r["rank"], r["tool"], "category", c)] += 1
    return [{"platform": repo["platform"], "rank": repo["rank"], "tool": t, "dimension": dim, "level": lv,
             "findings": n[(repo["platform"], repo["rank"], t, dim, lv)]}
            for repo in rrows for t in TOOLS for dim, levels in breakdown_levels().items() for lv in levels]


def density_breakdown(brows, rrows):
    """breakdown_counts -> per platform, tool and level: findings, pooled and median [Q1-Q3] per KLOC,
    and the number of repositories with at least one finding at that level."""
    kl = {(r["platform"], r["rank"]): r["kloc"] for r in rrows}
    by = defaultdict(list)
    for b in brows:
        by[(b["platform"], b["tool"], b["dimension"], b["level"])].append(b)
    out = []
    for p in PLATFORMS:
        total_kloc = sum(r["kloc"] for r in rrows if r["platform"] == p)
        for t in TOOLS:
            for dim, levels in breakdown_levels().items():
                for lv in levels:
                    rows = by[(p, t, dim, lv)]
                    d = sorted(b["findings"] / kl[(p, b["rank"])] for b in rows if kl[(p, b["rank"])])
                    q1, med, q3 = quartiles(d)
                    total = sum(b["findings"] for b in rows)
                    out.append({"platform": p, "tool": t, "dimension": dim, "level": lv, "findings": total,
                                "pooled_per_kloc": round(total / total_kloc, 4) if total_kloc else "",
                                "median_per_kloc": round(med, 4) if d else "", "q1": round(q1, 4) if d else "",
                                "q3": round(q3, 4) if d else "",
                                "repos_with": sum(b["findings"] > 0 for b in rows)})
    return out


def type_overlap(frows):
    """Supervisor feedback F5 (2026-11-26): can the low Jaccard be explained by the two tools reporting
    different types of weaknesses? Per platform (and all platforms pooled), for CodeQL (all suites, as in
    the Jaccard) and GitLab SAST: how many of the tool's findings have at least one CWE that the other tool
    reports somewhere on the same platform ("cwe"), and how many share a CWE or an OWASP category other than
    OWASP_UNMAPPED ("type", the type criterion of MATCH_MAIN). A finding outside these sets can never be
    matched, whatever the line tolerance. Based on the CWEs the tools report, not on what they can detect."""
    def cwes(r):
        return {c for c in r["cwes"].split(";") if c}

    def cats(r):
        return {c for c in r["categories"].split(";") if c and c != config.OWASP_UNMAPPED}

    other = {"codeql": "gitlab", "gitlab": "codeql"}
    out = []
    for p in [*PLATFORMS, "all"]:
        rows = {t: [r for r in frows if r["tool"] == t and p in (r["platform"], "all")] for t in other}
        cwe_set = {t: set().union(*map(cwes, rows[t])) for t in other}
        cat_set = {t: set().union(*map(cats, rows[t])) for t in other}
        for t, o in other.items():
            n = len(rows[t])
            n_cwe = sum(bool(cwes(r) & cwe_set[o]) for r in rows[t])
            n_type = sum(bool(cwes(r) & cwe_set[o]) or bool(cats(r) & cat_set[o]) for r in rows[t])
            out.append({"platform": p, "tool": t, "findings": n,
                        "findings_without_cwe": sum(not cwes(r) for r in rows[t]),
                        "distinct_cwes": len(cwe_set[t]), "distinct_cwes_shared": len(cwe_set[t] & cwe_set[o]),
                        "findings_cwe_shared": n_cwe, "share_cwe_shared": round(n_cwe / n, 4) if n else "",
                        "findings_type_shared": n_type, "share_type_shared": round(n_type / n, 4) if n else ""})
    return out


def codeql_flow_kinds(raw_root):
    """F5 (2026-11-26): how many CodeQL findings come from data-flow queries? Per platform (and pooled),
    the CodeQL findings (same filter as owasp.findings: TEST_DIRS dropped) by the query's declared kind
    ("path-problem" = source-to-sink data-flow query, "problem" = no path) and by whether the result
    carries a codeFlows path in the SARIF."""
    n = Counter()
    for p in PLATFORMS:
        for repo in sorted((raw_root / p).iterdir()):
            for sarif in sorted(repo.glob("codeql-*.sarif")):
                for run in json.loads(sarif.read_text()).get("runs", []):
                    rules = {r["id"]: r for comp in [run["tool"]["driver"], *run["tool"].get("extensions", [])]
                             for r in comp.get("rules", [])}
                    for res in run.get("results", []):
                        path = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                        if in_test_dir(path):
                            continue
                        kind = rules.get(res["ruleId"], {}).get("properties", {}).get("kind", "unknown")
                        flow = bool(res.get("codeFlows"))
                        for key in (p, "all"):
                            n[(key, "findings")] += 1
                            n[(key, f"kind_{kind}")] += 1
                            n[(key, "with_codeflows")] += flow
    out = []
    for p in [*PLATFORMS, "all"]:
        tot = n[(p, "findings")]
        out.append({"platform": p, "findings": tot,
                    "kind_path_problem": n[(p, "kind_path-problem")], "kind_problem": n[(p, "kind_problem")],
                    "kind_other": tot - n[(p, "kind_path-problem")] - n[(p, "kind_problem")],
                    "with_codeflows": n[(p, "with_codeflows")],
                    "share_path_problem": round(n[(p, "kind_path-problem")] / tot, 4) if tot else "",
                    "share_with_codeflows": round(n[(p, "with_codeflows")] / tot, 4) if tot else ""})
    return out


def location_share(frows):
    """Supervisor feedback F6 (2026-11-29): where in the code base are the findings located? Per platform
    (and pooled) and tool, the number and share of findings in server-side files according to the
    screening's deterministic backend rule (screen.backend_files: a file in one of BACKEND_DIRS in the
    root, or named *.server.<ext> / *.functions.<ext>, with an extension in BACKEND_EXT, outside
    SKIP_DIRS). Path-based, so an estimate: server-side code outside these places counts as "other"."""
    n = Counter()
    for r in frows:
        server = bool(screen.backend_files([r["path"]]))
        for key in (r["platform"], "all"):
            n[(key, r["tool"], "findings")] += 1
            n[(key, r["tool"], "server_side")] += server
    out = []
    for p in [*PLATFORMS, "all"]:
        for t in TOOLS:
            tot, srv = n[(p, t, "findings")], n[(p, t, "server_side")]
            out.append({"platform": p, "tool": t, "findings": tot, "server_side": srv, "other": tot - srv,
                        "share_server_side": round(srv / tot, 4) if tot else ""})
    return out


def nested(frows, rrows, n):
    """The rows of the first n repositories per platform, in screening order (lowest rank first)."""
    keep = set()
    for p in PLATFORMS:
        ranks = sorted(r["rank"] for r in rrows if r["platform"] == p)
        keep |= {(p, k) for k in ranks[:n]}
    return ([r for r in frows if (r["platform"], r["rank"]) in keep],
            [r for r in rrows if (r["platform"], r["rank"]) in keep])


def run(args):
    raw_root = Path("/data/scan") / args.freeze_date / "raw"
    out = Path("/data/analysis") / args.freeze_date
    out.mkdir(parents=True, exist_ok=True)
    idx = load_lists(Path("/data/owasp/2025/owasp2025_cwe.csv"))
    default_ids = codeql_default_ids(out / "codeql_default_ids.json")
    frows, rrows, jrows = collect_rows(raw_root, idx, default_ids)
    write_csv(out / "findings.csv", frows)
    write_csv(out / "repos.csv", rrows)
    write_csv(out / "jaccard_repos.csv", jrows)
    jac = jaccard_summary(jrows)
    write_csv(out / "jaccard.csv", jac)
    cat_rows, sev_rows, cwe_rows, dens_rows = summarise(frows, rrows)
    write_csv(out / "rq1_category.csv", cat_rows)
    write_csv(out / "rq1_severity.csv", sev_rows)
    write_csv(out / "rq1_cwe.csv", cwe_rows)
    write_csv(out / "rq2_density.csv", dens_rows)
    brows = breakdown_counts(frows, rrows)
    write_csv(out / "repos_breakdown.csv", brows)
    write_csv(out / "rq2_density_breakdown.csv", density_breakdown(brows, rrows))
    nested_dens = summarise(*nested(frows, rrows, config.NESTED_N))[3]
    write_csv(out / f"rq2_density_n{config.NESTED_N}.csv", nested_dens)
    overlap = type_overlap(frows)
    write_csv(out / "type_overlap.csv", overlap)
    flows = codeql_flow_kinds(raw_root)
    write_csv(out / "codeql_flow_kinds.csv", flows)
    loc = location_share(frows)
    write_csv(out / "location_share.csv", loc)
    print(f"analyse: {len(default_ids)} default-suite rule ids, {len(frows)} finding rows, {len(rrows)} repos")
    for r in dens_rows:
        print(f"  {r['platform']:8} {r['tool']:14} {r['findings']:5} findings / {r['kloc']:7} KLOC: "
              f"pooled {r['pooled_per_kloc']}, median {r['median_per_kloc']} [{r['q1']}-{r['q3']}], zero {r['repos_zero']}")
    for r in jac:
        print(f"  {r['platform']:8} rule {r['rule']}{'*' if r['main'] else ' '} matched {r['matched']:4} "
              f"J pooled {r['jaccard_pooled']}, median per repo {r['jaccard_median']} (zero in {r['repos_jaccard_zero']}/{r['repos']})")
    for r in nested_dens:
        if r["tool"] == "combined":
            print(f"  {r['platform']:8} first {r['repos']} repos: {r['findings']:5} findings, "
                  f"median {r['median_per_kloc']} [{r['q1']}-{r['q3']}] per KLOC")
    for r in overlap:
        print(f"  {r['platform']:8} {r['tool']:7} {r['findings']:5} findings: CWE shared with other tool "
              f"{r['findings_cwe_shared']} ({r['share_cwe_shared']}), type shared {r['findings_type_shared']} "
              f"({r['share_type_shared']}); distinct CWEs {r['distinct_cwes']}, shared {r['distinct_cwes_shared']}")
    for r in flows:
        print(f"  {r['platform']:8} CodeQL {r['findings']:5} findings: path-problem {r['kind_path_problem']} "
              f"({r['share_path_problem']}), problem {r['kind_problem']}, other {r['kind_other']}, "
              f"with codeFlows {r['with_codeflows']} ({r['share_with_codeflows']})")
    for r in loc:
        if r["tool"] != "codeql_default":
            print(f"  {r['platform']:8} {r['tool']:8} {r['findings']:5} findings: server-side files "
                  f"{r['server_side']} ({r['share_server_side']}), other {r['other']}")
    print(f"analyse: done -> {out}")
