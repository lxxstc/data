#!/usr/bin/env python3
# i39645: public code search (GitHub API / grep.app / Sourcegraph / GitHub HTML / Wayback / Confluence)
import json, os, re, subprocess, sys, time, tempfile, urllib.parse

TOKEN = os.environ.get("GH_TOKEN", "")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
OUT = "out/i39645"
RAW = OUT + "/raw"
os.makedirs(RAW, exist_ok=True)
T0 = time.time()
DEADLINE = T0 + 2100  # 35 min for github search retries


def log(*a):
    print("[%6.1fs]" % (time.time() - T0), *a, flush=True)


def http(url, headers=None, timeout=45, method=None, body=None, follow=True):
    hf = tempfile.NamedTemporaryFile(delete=False).name
    bf = tempfile.NamedTemporaryFile(delete=False).name
    cmd = ["curl", "-sS", "-m", str(timeout), "-D", hf, "-o", bf, "-w", "%{http_code}", "-A", UA]
    if follow:
        cmd.append("-L")
    if method:
        cmd += ["-X", method]
    tb = None
    if body is not None:
        if isinstance(body, str):
            body = body.encode()
        tb = tempfile.NamedTemporaryFile(delete=False)
        tb.write(body)
        tb.close()
        cmd += ["--data-binary", "@" + tb.name]
    for k, v in (headers or {}).items():
        cmd += ["-H", "%s: %s" % (k, v)]
    cmd.append(url)
    p = subprocess.run(cmd, capture_output=True)
    code = 0
    try:
        code = int(p.stdout.decode().strip() or 0)
    except Exception:
        pass
    hdr = {}
    try:
        for line in open(hf, errors="ignore").read().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                hdr[k.strip().lower()] = v.strip()
    except Exception:
        pass
    b = b""
    try:
        b = open(bf, "rb").read()
    except Exception:
        pass
    for f in (hf, bf):
        try:
            os.unlink(f)
        except Exception:
            pass
    if tb is not None:
        try:
            os.unlink(tb.name)
        except Exception:
            pass
    return code, hdr, b


def save_raw(name, b):
    try:
        with open(os.path.join(RAW, name), "wb") as f:
            f.write(b)
    except Exception:
        pass


def safe(s, n=48):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:n]


GH_HDR = {
    "Authorization": "Bearer " + TOKEN,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
last_gh = [0.0]


def gh_search_page(q, page=1, per_page=100):
    url = "https://api.github.com/search/code?q=" + urllib.parse.quote(q) + \
          "&per_page=%d&page=%d" % (per_page, page)
    rec = {"page": page}
    for attempt in range(1, 9):
        gap = 8.0 - (time.time() - last_gh[0])
        if gap > 0:
            time.sleep(gap)
        st, h, b = http(url, GH_HDR, timeout=90)
        last_gh[0] = time.time()
        j = None
        try:
            j = json.loads(b)
        except Exception:
            pass
        if st == 200 and isinstance(j, dict) and "items" in j:
            items = j.get("items", [])
            slim = []
            for it in items:
                r = it.get("repository") or {}
                slim.append({
                    "repo": r.get("full_name"),
                    "owner": (r.get("owner") or {}).get("login"),
                    "path": it.get("path"),
                    "url": it.get("html_url"),
                    "desc": r.get("description"),
                    "updated": r.get("updated_at"),
                })
            rec.update({
                "status": 200,
                "count": len(items),
                "items": slim,
                "incomplete": j.get("incomplete_results"),
                "search_remaining": h.get("x-ratelimit-remaining"),
                "resource": h.get("x-ratelimit-resource"),
            })
            rec["total_count"] = j.get("total_count")
            return rec
        msg = ""
        if isinstance(j, dict):
            msg = str(j.get("message", ""))
        else:
            msg = b[:300].decode("utf-8", "ignore")
        rec["last_error"] = {"status": st, "msg": msg[:300], "attempt": attempt}
        wait = None
        m = re.search(r"try again in\s+([0-9.]+)\s*s", msg)
        if m:
            wait = float(m.group(1)) + 5
        if h.get("retry-after"):
            try:
                wait = max(wait or 0, float(h["retry-after"]) + 5)
            except Exception:
                pass
        if wait is None and h.get("x-ratelimit-remaining") == "0" and h.get("x-ratelimit-reset"):
            try:
                wait = max(10.0, int(h["x-ratelimit-reset"]) - time.time() + 5)
            except Exception:
                wait = 65
        if wait is None and st in (403, 429):
            wait = 65
        if wait is None:
            break
        wait = min(max(wait, 5.0), 330.0)
        if time.time() + wait > DEADLINE:
            rec["deadline_hit"] = True
            break
        log("gh retry", q, page, "attempt", attempt, st, "wait %.1fs" % wait, msg[:120])
        time.sleep(wait)
    rec["ok"] = False
    return rec


def gh_search(q, maxpages=1, per_page=100):
    out = {"q": q, "pages": [], "total": None}
    for page in range(1, maxpages + 1):
        rec = gh_search_page(q, page, per_page)
        out["pages"].append(rec)
        if rec.get("total_count") is not None:
            out["total"] = rec.get("total_count")
        if rec.get("status") != 200:
            break
        if rec.get("count", 0) < per_page:
            break
    return out


def gh_repo_search(q):
    url = "https://api.github.com/search/repositories?q=" + urllib.parse.quote(q) + "&per_page=50"
    for attempt in range(1, 6):
        gap = 8.0 - (time.time() - last_gh[0])
        if gap > 0:
            time.sleep(gap)
        st, h, b = http(url, GH_HDR, timeout=60)
        last_gh[0] = time.time()
        j = None
        try:
            j = json.loads(b)
        except Exception:
            pass
        if st == 200 and isinstance(j, dict) and "items" in j:
            items = [{"full_name": it.get("full_name"), "desc": it.get("description"),
                      "updated": it.get("updated_at"), "fork": it.get("fork"),
                      "owner_type": (it.get("owner") or {}).get("type")}
                     for it in j.get("items", [])]
            return {"q": q, "status": 200, "total": j.get("total_count"), "items": items}
        msg = str((j or {}).get("message", "")) if isinstance(j, dict) else b[:300].decode("utf-8", "ignore")
        wait = None
        m = re.search(r"try again in\s+([0-9.]+)\s*s", msg)
        if m:
            wait = float(m.group(1)) + 5
        if h.get("retry-after"):
            try:
                wait = max(wait or 0, float(h["retry-after"]) + 5)
            except Exception:
                pass
        if wait is None and st in (403, 429):
            wait = 65
        if wait is None:
            return {"q": q, "status": st, "msg": msg[:300]}
        wait = min(max(wait, 5.0), 330.0)
        if time.time() + wait > DEADLINE:
            return {"q": q, "status": st, "msg": msg[:300], "deadline_hit": True}
        log("gh repo-search retry", q, st, "wait %.1fs" % wait)
        time.sleep(wait)
    return {"q": q, "status": st, "msg": msg[:300]}


def main():
    summary = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "token": bool(TOKEN)}
    cands = {}

    def add_cand(repo, source, path=None):
        if not repo:
            return
        c = cands.setdefault(repo, {"repo": repo, "sources": [], "paths": []})
        if source not in c["sources"]:
            c["sources"].append(source)
        if path and path not in c["paths"] and len(c["paths"]) < 8:
            c["paths"].append(path)

    # ---------- 1. GitHub code search API ----------
    code_queries = [
        ("gh_github_repository", 'code:"github_repository"', 3),
        ("gh_github_repository_botim", 'code:"github_repository" botim', 2),
        ("gh_github_repository_mp", 'code:"github_repository" mp', 2),
        ("gh_github_repository_appid", 'code:"github_repository" appid', 2),
        ("gh_github_repository_devbotim", 'code:"github_repository" "developer.botim.me"', 2),
        ("gh_github_repository_mpunpkg", 'code:"github_repository" "mpunpkg.botim.me"', 2),
        ("gh_github_repository_ogold", 'code:"github_repository" "me.botim.sp.ogold"', 2),
        ("gh_github_repository_release", 'code:"github_repository" "release_source_mode"', 2),
        ("gh_github_repository_workflows", 'code:"github_repository" path:.github/workflows', 2),
        ("gh_release_source_mode_botim", 'code:"release_source_mode" botim', 2),
        ("gh_genCiScript", 'code:"genCiScript"', 2),
        ("gh_genCiScript_path", 'code:"genCiScript" path:.github', 2),
        ("gh_developer_botim_me", 'code:"developer.botim.me" -repo:lxxstc/data -repo:lxxstc/BayesPython', 2),
        ("gh_mpunpkg_botim_me", 'code:"mpunpkg.botim.me"', 2),
        ("gh_ogold", 'code:"me.botim.sp.ogold"', 2),
        ("gh_botim_api_p", 'code:"/api/p/genCiScript"', 2),
    ]
    gh_results = {}
    for key, q, mp in code_queries:
        r = gh_search(q, maxpages=mp)
        gh_results[key] = r
        n = 0
        for pg in r["pages"]:
            for it in pg.get("items", []):
                n += 1
                add_cand(it.get("repo"), "gh:" + key, it.get("path"))
        log("GH code", key, "total", r.get("total"), "pages", len(r["pages"]), "hits", n,
            "ok", [p.get("status") for p in r["pages"]])
    json.dump(gh_results, open(OUT + "/gh_code_search.json", "w"), ensure_ascii=False)

    # ---------- GitHub repo / owner discovery ----------
    repo_queries = [
        "botim in:name",
        "algento in:name",
        "botim-mp in:name",
        "botim.me in:description",
        "botim in:org",
        "algento in:org",
        "botim in:login",
    ]
    rs = {}
    for q in repo_queries:
        r = gh_repo_search(q)
        rs[q] = r
        log("GH repo-search", q, r.get("status"), r.get("total"))
    json.dump(rs, open(OUT + "/gh_repo_search.json", "w"), ensure_ascii=False)

    # ---------- 2. grep.app ----------
    grep_res = {}
    for q in ["github_repository", "release_source_mode", "genCiScript",
              "developer.botim.me", "mpunpkg.botim.me", "me.botim.sp.ogold",
              "github_repository botim", "release_source_mode botim"]:
        url = "https://grep.app/api/search?q=" + urllib.parse.quote(q)
        st, h, b = http(url, {"Accept": "application/json"}, timeout=45)
        save_raw("grepapp_" + safe(q) + ".json", b)
        rec = {"q": q, "status": st, "bytes": len(b)}
        try:
            j = json.loads(b)
            hits = j.get("hits") or {}
            rec["total"] = hits.get("total")
            rec["repos"] = []
            for hh in (hits.get("hits") or [])[:60]:
                rp = hh.get("repo") or {}
                repo = rp.get("raw") if isinstance(rp, dict) else rp
                path = hh.get("path") or {}
                if isinstance(path, dict):
                    path = path.get("raw")
                if repo:
                    rec["repos"].append({"repo": repo, "path": path})
                    add_cand(repo, "grep.app:" + q, path)
        except Exception as e:
            rec["err"] = str(e)[:120]
            rec["snippet"] = b[:300].decode("utf-8", "ignore")
        grep_res[q] = rec
        log("grep.app", q, st, rec.get("total"), rec.get("err", ""))
        time.sleep(1.0)
    json.dump(grep_res, open(OUT + "/grepapp_results.json", "w"), ensure_ascii=False)

    # ---------- 3. Sourcegraph stream ----------
    sg_res = {}
    sg_queries = [
        "context:global github_repository",
        "context:global release_source_mode",
        "context:global genCiScript",
        'context:global "developer.botim.me"',
        'context:global "mpunpkg.botim.me"',
        'context:global "github_repository" botim',
        'context:global "algento"',
    ]
    for q in sg_queries:
        url = "https://sourcegraph.com/.api/search/stream?q=" + urllib.parse.quote(q) + "&v=V3&t=literal"
        st, h, b = http(url, {"Accept": "text/event-stream"}, timeout=90)
        txt = b.decode("utf-8", "ignore")
        save_raw("sourcegraph_" + safe(q) + ".txt", b)
        repos = sorted(set(re.findall(r'"repository"\s*:\s*"([^"]+)"', txt)))[:200]
        rec = {"q": q, "status": st, "bytes": len(b), "repos": repos,
               "match_count": txt.count("event: matches")}
        if not repos:
            rec["snippet"] = txt[:300]
        for rp in repos:
            add_cand(rp, "sourcegraph:" + q)
        sg_res[q] = rec
        log("sourcegraph", q, st, "bytes", len(b), "repos", len(repos))
        time.sleep(1.0)
    json.dump(sg_res, open(OUT + "/sourcegraph_results.json", "w"), ensure_ascii=False)

    # ---------- 4. unauthenticated GitHub HTML search + gist search ----------
    html_res = {}
    html_queries = [
        ('"github_repository"', "code"),
        ('"release_source_mode"', "code"),
        ('"genCiScript"', "code"),
        ('"developer.botim.me"', "code"),
        ('botim', "repositories"),
        ('algento', "repositories"),
    ]
    for q, typ in html_queries:
        url = "https://github.com/search?q=" + urllib.parse.quote(q) + "&type=" + typ
        st, h, b = http(url, None, timeout=45)
        key = safe(q + "_" + typ)
        save_raw("ghhtml_" + key + ".html", b)
        txt = b.decode("utf-8", "ignore")
        rec = {"q": q, "type": typ, "status": st, "bytes": len(b),
               "signin_wall": ("Sign in to search code" in txt or "sign in to search code" in txt.lower()),
               "link_repos": sorted(set(re.findall(r'href="/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"', txt)))[:60]}
        html_res[key] = rec
        log("ghhtml", q, typ, st, "signin", rec["signin_wall"], "repos", len(rec["link_repos"]))
        time.sleep(1.0)
    for q in ["github_repository", "release_source_mode", "developer.botim.me"]:
        url = "https://gist.github.com/search?q=" + urllib.parse.quote(q)
        st, h, b = http(url, None, timeout=45)
        save_raw("gist_" + safe(q) + ".html", b)
        html_res["gist:" + q] = {"q": q, "status": st, "bytes": len(b)}
        log("gist", q, st, len(b))
        time.sleep(1.0)
    json.dump(html_res, open(OUT + "/gh_html_results.json", "w"), ensure_ascii=False)

    # ---------- 5. Wayback / Confluence ----------
    wb = {}
    wb_urls = [
        ("cdx_page", "https://web.archive.org/cdx/search/cdx?url=algento.atlassian.net/wiki/spaces/OpenPlatfo/pages/2199158816*&output=json&limit=50"),
        ("cdx_domain", "https://web.archive.org/cdx/search/cdx?url=algento.atlassian.net&matchType=domain&output=json&limit=300&collapse=urlkey"),
        ("avail_page", "https://archive.org/wayback/available?url=" + urllib.parse.quote(
            "algento.atlassian.net/wiki/spaces/OpenPlatfo/pages/2199158816/Github+Workflow+Migration")),
        ("avail_domain", "https://archive.org/wayback/available?url=" + urllib.parse.quote("algento.atlassian.net")),
    ]
    for k, url in wb_urls:
        st, h, b = http(url, None, timeout=90)
        save_raw("wayback_" + k + ".txt", b)
        wb[k] = {"status": st, "bytes": len(b), "snippet": b[:400].decode("utf-8", "ignore")}
        log("wayback", k, st, len(b))
        time.sleep(1.0)

    # Confluence direct
    conf = {}
    conf_urls = [
        ("page", "https://algento.atlassian.net/wiki/spaces/OpenPlatfo/pages/2199158816/Github+Workflow+Migration"),
        ("rest_v1", "https://algento.atlassian.net/wiki/rest/api/content/2199158816?expand=body.storage,title"),
        ("api_v2", "https://algento.atlassian.net/wiki/api/v2/pages/2199158816?body-format=storage"),
        ("rest_search", "https://algento.atlassian.net/wiki/rest/api/content/search?cql=id=2199158816"),
        ("rest_search_space", "https://algento.atlassian.net/wiki/rest/api/content/search?cql=space=OpenPlatfo"),
    ]
    for k, url in conf_urls:
        st, h, b = http(url, {"Accept": "application/json,text/html"}, timeout=60, follow=False)
        save_raw("confluence_" + k + ".txt", b)
        conf[k] = {"status": st, "loc": h.get("location"), "content_type": h.get("content-type"),
                   "bytes": len(b), "snippet": b[:500].decode("utf-8", "ignore")}
        log("confluence", k, st, h.get("location"), len(b))
        time.sleep(1.0)

    # search engines html
    se = {}
    se_urls = [
        ("ddg_conf", "https://html.duckduckgo.com/html/?q=%22Github+Workflow+Migration%22+algento"),
        ("ddg_ghrepo", "https://html.duckduckgo.com/html/?q=%22github_repository%22+botim"),
        ("bing_conf", "https://www.bing.com/search?q=%22algento.atlassian.net%22+2199158816"),
        ("bing_ghrepo", "https://www.bing.com/search?q=%22github_repository%22+%22botim%22"),
    ]
    for k, url in se_urls:
        st, h, b = http(url, None, timeout=45)
        save_raw("se_" + k + ".html", b)
        txt = b.decode("utf-8", "ignore")
        se[k] = {"status": st, "bytes": len(b),
                 "links": sorted(set(re.findall(r'https?://[^\s"<>]+', txt)))[:80]}
        log("se", k, st, len(b))
        time.sleep(1.0)
    json.dump({"wayback": wb, "confluence": conf, "search_engines": se},
              open(OUT + "/wayback_confluence.json", "w"), ensure_ascii=False)

    # ---------- candidate aggregation ----------
    cl = sorted(cands.values(), key=lambda x: (-len(x["sources"]), x["repo"]))
    json.dump(cl, open(OUT + "/candidates.json", "w"), ensure_ascii=False, indent=1)
    summary["candidate_count"] = len(cl)
    summary["candidates_top"] = cl[:60]
    summary["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary["elapsed_s"] = round(time.time() - T0, 1)
    json.dump(summary, open(OUT + "/summary.json", "w"), ensure_ascii=False)
    log("DONE candidates:", len(cl), "elapsed", summary["elapsed_s"])


if __name__ == "__main__":
    main()
