import sys, json, re, time, urllib.request, urllib.error
import secretstorage

REF = "xznuvxduwkfxljpezufa"
BASE = "https://api.supabase.com/v1"


def http(method, path, token, body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": "Bearer " + token}
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "ignore")
            return r.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")
    except Exception as e:
        return None, type(e).__name__


def collect_candidates():
    conn = secretstorage.dbus_init()
    coll = secretstorage.get_default_collection(conn)
    if coll.is_locked():
        print("collection locked; attempting unlock (GUI prompt may appear)", flush=True)
        coll.unlock()
    cands = []
    for item in coll.get_all_items():
        label = item.get_label() or ""
        if "supabase" not in label.lower():
            continue
        print("SUPABASE ITEM label:", label[:60], flush=True)
        secret = item.get_secret()
        s = secret.decode("utf-8", "ignore") if isinstance(secret, (bytes, bytearray)) else str(secret)
        s = s.strip()
        print("secret len:", len(s), "sbp_prefix:", s.startswith("sbp_"), flush=True)
        cands.append(s)
        try:
            parsed = json.loads(s)

            def walk(obj):
                if isinstance(obj, dict):
                    for v in obj.values():
                        yield from walk(v)
                elif isinstance(obj, list):
                    for v in obj:
                        yield from walk(v)
                elif isinstance(obj, str):
                    yield obj

            for val in walk(parsed):
                if len(val) >= 10:
                    cands.append(val)
        except Exception:
            pass
        for pat in (r"sbp_[A-Za-z0-9_\-]+", r"eyJ[A-Za-z0-9_\-\.]+"):
            for m in re.findall(pat, s):
                cands.append(m)
    # dedupe preserving order
    seen = set()
    out = []
    for c in cands:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def get_token():
    for cand in collect_candidates():
        code, raw = http("GET", f"/projects/{REF}", cand)
        if code == 200:
            print("WORKING TOKEN len:", len(cand), flush=True)
            return cand
        print("cand len", len(cand), "-> HTTP", code, flush=True)
    return None


def project_status(token):
    code, raw = http("GET", f"/projects/{REF}", token)
    if code != 200:
        return code, None, raw
    d = json.loads(raw)
    return code, d.get("status"), raw


mode = sys.argv[1] if len(sys.argv) > 1 else "status"
token = get_token()
if not token:
    print("NO WORKING TOKEN FOUND")
    sys.exit(1)

code, status, _ = project_status(token)
print("GET project ->", code, "status:", status, flush=True)

if mode == "orgs":
    code, raw = http("GET", "/organizations", token)
    print("GET organizations ->", code, flush=True)
    try:
        orgs = json.loads(raw)
        if isinstance(orgs, dict):
            orgs = orgs.get("organizations") or orgs.get("data") or []
        print("org count:", len(orgs), flush=True)
        for o in orgs:
            if o.get("id") == "ogqkvsdelibnqerbzwcj":
                print("OUR ORG keys:", sorted(o.keys()), flush=True)
                for k in sorted(o.keys()):
                    lk = k.lower()
                    if any(t in lk for t in ("role", "plan", "tier")):
                        print(" field", k, "=", o.get(k), flush=True)
                    elif "member" in lk:
                        v = o.get(k)
                        print(" field", k, "= <present, type", type(v).__name__, "len", len(v) if hasattr(v, "__len__") else "?", ">", flush=True)
    except Exception as e:
        print("orgs parse fail:", type(e).__name__, "rawlen:", len(raw), flush=True)
    sys.exit(0)

if mode == "diag":
    code, raw = http("GET", "/users/me", token)
    print("GET /users/me ->", code, flush=True)
    myid = None
    try:
        me = json.loads(raw)
        print("me keys:", sorted(me.keys()) if isinstance(me, dict) else type(me).__name__, flush=True)
        if isinstance(me, dict):
            myid = me.get("id")
            for k in sorted(me.keys()):
                if any(t in k.lower() for t in ("role", "aud")):
                    print(" me field", k, "=", me.get(k), flush=True)
    except Exception as e:
        print("me parse fail:", type(e).__name__, flush=True)
    code, raw = http("GET", f"/organizations/ogqkvsdelibnqerbzwcj/members", token)
    print("GET org members ->", code, flush=True)
    try:
        members = json.loads(raw)
        if isinstance(members, dict):
            members = members.get("members") or members.get("data") or []
        print("member count:", len(members), flush=True)
        for m in members:
            if isinstance(m, dict) and myid and str(m.get("id", "")) == str(myid):
                print("MY MEMBER keys:", sorted(m.keys()), flush=True)
                for k in sorted(m.keys()):
                    if any(t in k.lower() for t in ("role", "owner", "admin")):
                        print(" my field", k, "=", m.get(k), flush=True)
    except Exception as e:
        print("members parse fail:", type(e).__name__, "rawlen:", len(raw), flush=True)
    code, raw = http("GET", f"/projects/{REF}", token)
    try:
        proj = json.loads(raw)
        print("PROJECT keys:", sorted(proj.keys()), flush=True)
        for k in sorted(proj.keys()):
            if any(t in k.lower() for t in ("status", "restrict", "paus", "region", "plan")):
                print(" proj field", k, "=", proj.get(k), flush=True)
    except Exception as e:
        print("proj parse fail:", type(e).__name__, flush=True)
    sys.exit(0)

MEASURE_QUERIES = [
    ("db_size", "select pg_size_pretty(pg_database_size(current_database())) as db_size, pg_database_size(current_database()) as db_bytes"),
    ("tables", "select relname, pg_total_relation_size(c.oid) as total_bytes, pg_relation_size(c.oid) as heap_bytes, pg_indexes_size(c.oid) as index_bytes from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'public' and c.relkind = 'r' order by total_bytes desc limit 30"),
    ("indexes", "select relname, indexrelname, pg_relation_size(indexrelid) as bytes, idx_scan from pg_stat_user_indexes order by pg_relation_size(indexrelid) desc limit 30"),
    ("counts", "select (select count(*) from public.findings) as findings, (select count(*) from public.finding_sources) as sources, (select count(*) from public.ct_source_runs) as source_runs, (select max(observed_at) from public.findings) as latest_finding"),
    ("age_buckets", "select date_trunc('month', observed_at) as month, count(*) as n from public.findings group by 1 order by 1"),
    ("dead_tuples", "select relname, n_live_tup, n_dead_tup, last_autovacuum, last_vacuum from pg_stat_user_tables order by n_dead_tup desc limit 15"),
]

if mode == "measure":
    results = {}
    for name, q in MEASURE_QUERIES:
        code, raw = http("POST", f"/projects/{REF}/database/query", token, body={"query": q})
        print(f"Q {name} -> HTTP {code}", flush=True)
        if code == 200:
            try:
                results[name] = json.loads(raw)
                print(json.dumps(results[name])[:1500], flush=True)
            except Exception as e:
                print(" parse fail:", type(e).__name__, "rawlen:", len(raw), flush=True)
        else:
            print(" error:", raw[:200], flush=True)
    with open("/tmp/opencode/measure.json", "w") as f:
        json.dump(results, f, indent=2, default=str)
    print("saved /tmp/opencode/measure.json keys:", sorted(results.keys()), flush=True)
    sys.exit(0)

if mode == "members":
    code, raw = http("GET", "/organizations/ogqkvsdelibnqerbzwcj/members", token)
    print("GET org members ->", code, flush=True)
    try:
        members = json.loads(raw)
        if isinstance(members, dict):
            members = members.get("members") or members.get("data") or []
        print("member count:", len(members), flush=True)
        for i, m in enumerate(members):
            if not isinstance(m, dict):
                continue
            print(f"MEMBER {i} keys:", sorted(m.keys()), flush=True)
            for k in sorted(m.keys()):
                lk = k.lower()
                v = m.get(k)
                if any(t in lk for t in ("role", "owner", "admin")):
                    print(" field", k, "=", v, flush=True)
                elif "email" in lk and isinstance(v, str) and "@" in v:
                    print(" field", k, "= <redacted>@" + v.split("@", 1)[1], flush=True)
    except Exception as e:
        print("members parse fail:", type(e).__name__, "rawlen:", len(raw), flush=True)
    sys.exit(0)

if mode == "restore" and status != "ACTIVE_HEALTHY":
    code, raw = http("POST", f"/projects/{REF}/restore", token, body={})
    print("POST restore ->", code, flush=True)
    try:
        d = json.loads(raw)
        if isinstance(d, dict):
            print("restore resp status:", d.get("status"), "message:", str(d.get("message", ""))[:200], flush=True)
    except Exception:
        print("restore resp (non-json, len):", len(raw), flush=True)
    for i in range(24):
        time.sleep(20)
        code, status, _ = project_status(token)
        print(f"poll {i+1}: HTTP {code} status: {status}", flush=True)
        if status == "ACTIVE_HEALTHY":
            break

if mode in ("restore", "sqltest"):
    code, raw = http("POST", f"/projects/{REF}/database/query", token, body={"query": "select 1 as ok"})
    print("SQL select 1 ->", code, flush=True)
    if code == 200:
        print("SQL result:", raw[:300], flush=True)
    else:
        print("SQL error body (first 300):", raw[:300], flush=True)
