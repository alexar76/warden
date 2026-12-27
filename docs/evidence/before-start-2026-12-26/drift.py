"""One exact version of an MCP server, resolved as of eleven dates in a month: how many different dependency sets?

    drift.py npm|pypi NAME...      prints one JSON line per server. Resolves only: nothing is installed or run.
"""
import datetime as dt, json, os, re, subprocess, sys, tempfile, urllib.parse, urllib.request

START = dt.datetime(2026, 11, 26, 12, tzinfo=dt.timezone.utc)
DATES = [(START + dt.timedelta(days=3 * i)).strftime("%Y-%m-%dT%H:%M:%SZ") for i in range(11)]
PRE = re.compile(r"-|(a|b|rc|dev)\d*$")


def get(url):
    return json.load(urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "dependency-drift/1"}), timeout=30))


def newest_on_start(kind, name):
    if kind == "npm":
        d = get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
        times = {v: t for v, t in d["time"].items() if v in d["versions"]}
    else:
        times = {v: min(f["upload_time_iso_8601"] for f in fs) for v, fs in get(f"https://pypi.org/pypi/{name}/json")["releases"].items() if fs}
    old = {v: t for v, t in times.items() if t[:19] < DATES[0][:19] and not PRE.search(v)}
    return max(old, key=old.get)


def resolve(kind, name, version, date):
    if kind == "pypi":
        r = subprocess.run(["uv", "pip", "compile", "-q", "--no-header", "--no-annotate", "--exclude-newer", date, "-"],
                           input=f"{name}=={version}", capture_output=True, text=True)
        return sorted(l.strip() for l in r.stdout.splitlines() if "==" in l) if r.returncode == 0 else r.stderr[-300:]
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "package.json"), "w").write('{"name":"x","version":"1.0.0"}')
        r = subprocess.run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline",
                            f"--before={date}", f"{name}@{version}"], cwd=d, capture_output=True, text=True)
        if r.returncode:
            return r.stderr[-300:]
        lock = json.load(open(os.path.join(d, "package-lock.json")))["packages"]
        return sorted(f"{p}@{v['version']}" for p, v in lock.items() if p)


kind = sys.argv[1]
for name in sys.argv[2:]:
    try:
        version = newest_on_start(kind, name)
        sets = [resolve(kind, name, version, d) for d in DATES]
        bad = [s for s in sets if isinstance(s, str)]
        if bad:
            print(json.dumps({"registry": kind, "package": name, "version": version, "error": bad[0]}), flush=True); continue
        order = []
        for s in sets:
            if s not in order: order.append(s)
        print(json.dumps({"registry": kind, "package": name, "version": version, "dates": DATES, "packages": len(sets[-1]),
                          "set": [order.index(s) + 1 for s in sets], "distinct": len(order),
                          "changedSinceFirst": [len(set(s) - set(sets[0])) for s in sets]}), flush=True)
    except Exception as e:
        print(json.dumps({"registry": kind, "package": name, "error": repr(e)[:200]}), flush=True)
