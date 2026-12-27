import json,re,urllib.request,urllib.parse,concurrent.futures as c,datetime as D,collections,random
L=open("warden/lists/malware-list.tsv",encoding="utf8",errors="replace").read().split("\n")
print("sample",[l[:90] for l in L[:4]])
names=[]
for l in L:
    m=re.search(r'(?:^|\t)((?:@[^\s/\t]+/)?[^\s\t/]*mcp[^\s\t/]*)',l)
    if m: names.append((l.split("\t")[0],m[1],l))
print("lines with mcp",len(names),collections.Counter(n[0][:12] for n in names).most_common(4))
npm=sorted({n[1] for n in names}); random.seed(1); npm=random.sample(npm,min(500,len(npm)))
def J(u,data=None):
    return json.load(urllib.request.urlopen(urllib.request.Request(u,data=data,headers={"User-Agent":"lag-count/1"}),timeout=20))
P=lambda s:D.datetime.strptime(s[:19],"%Y-%m-%dT%H:%M:%S")
def one(n):
    try: v=J("https://api.osv.dev/v1/query",json.dumps({"package":{"name":n,"ecosystem":"npm"}}).encode()).get("vulns",[])
    except Exception: return n,"osv err",None
    v=[x for x in v if x["id"].startswith("MAL-")]
    if not v: return n,"no npm record",None
    o=[P(q["import_time"]) for x in v for q in ((x.get("database_specific") or {}).get("malicious-packages-origins") or []) if q.get("import_time")]
    o+= [P(x["published"]) for x in v if not x["published"].endswith("T00:00:00Z")]
    try: t=J("https://registry.npmjs.org/"+urllib.parse.quote(n,safe="@")).get("time") or {}
    except Exception: return n,"gone from npm",None
    vs={k:P(z) for k,z in t.items() if k not in("created","modified","unpublished") and "security" not in k}
    if not vs or not o: return n,"no times",None
    bad={y for x in v for a in x["affected"] for y in (a.get("versions") or [])}
    ts=[z for k,z in vs.items() if k in bad] or list(vs.values())
    legit=len(vs)-len([k for k in vs if k in bad]) if bad else 0
    return n,"ok",((min(o)-min(ts)).total_seconds()/86400,legit,min(ts).isoformat()+"Z",min(o).isoformat()+"Z")
with c.ThreadPoolExecutor(24) as p: R=list(p.map(one,npm))
print(collections.Counter(r[1] for r in R)); X=sorted(r[2][0] for r in R if r[2] and r[2][0]>0)
print("n",len(X),"median days",X[len(X)//2] if X else None,{d:round(sum(x<=d for x in X)/len(X),2) for d in(1,2,3,7,14,30)} if X else "")
print("with other versions",[(r[0],round(r[2][0],2),r[2][1]) for r in R if r[2] and r[2][1]>3][:15])
H=sorted(r[2][0] for r in R if r[2] and r[2][1]>3 and r[2][0]>=0)
print("HIJACKED-LIKE (more than 3 other versions): n",len(H),"median d",round(H[len(H)//2],2),{d:sum(x<=d for x in H) for d in(1,2,3,7,14)},"max",round(H[-1],1))

json.dump({"measuredAt":D.datetime.utcnow().isoformat(timespec="seconds")+"Z","sampled":len(npm),"outcomes":dict(collections.Counter(r[1] for r in R)),
 "columns":["package","days","otherVersions","firstMaliciousRelease","firstRecord"],
 "rows":sorted([[r[0],round(r[2][0],3),r[2][1],r[2][2],r[2][3]] for r in R if r[2]],key=lambda x:x[1])},open("warden/docs/evidence/before-start-2026-12-26/time-to-record.json","w"),indent=0)
