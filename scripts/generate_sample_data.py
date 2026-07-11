#!/usr/bin/env python3
"""Ariadne synthetic sample_data generator (PS-02). See docs/DATA_NOTES.md."""
import csv, json, random, sys, os
from datetime import date, timedelta
from collections import Counter

random.seed(42)
TODAY = date(2026, 7, 11)
OUT = sys.argv[1] if len(sys.argv) > 1 else "sample_data"
os.makedirs(OUT, exist_ok=True)

PERMISSIVE = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "BSD-2-Clause"]
WEAK = ["LGPL-2.1", "LGPL-3.0", "MPL-2.0"]
STRONG = ["GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"]

LR = []
for lic in PERMISSIVE:
    LR.append({"license": lic, "category": "permissive", "proprietary_conflict": False,
               "risk_level": "none", "note": "Compatible with proprietary distribution."})
for lic in WEAK:
    LR.append({"license": lic, "category": "weak-copyleft", "proprietary_conflict": False,
               "risk_level": "review", "note": "OK for dynamic linking; review if modified/static."})
for lic in STRONG:
    LR.append({"license": lic, "category": "strong-copyleft", "proprietary_conflict": True,
               "risk_level": "critical", "note": "Viral copyleft — conflicts with proprietary code."})
LR.append({"license": "NOASSERTION", "category": "unknown", "proprietary_conflict": True,
           "risk_level": "high", "note": "No license declared — unknown legal status."})
LICENSE_RULES = LR[:15]

REAL = [("log4j-core","maven"),("jackson-databind","maven"),("spring-core","maven"),
        ("spring-web","maven"),("commons-collections","maven"),("snakeyaml","maven"),
        ("netty-handler","maven"),("guava","maven"),("slf4j-api","maven"),
        ("lodash","npm"),("axios","npm"),("express","npm"),("minimist","npm"),
        ("node-fetch","npm"),("moment","npm"),("ws","npm"),("semver","npm"),
        ("json5","npm"),("qs","npm"),("ejs","npm"),("requests","pypi"),("urllib3","pypi"),
        ("flask","pypi"),("jinja2","pypi"),("pyyaml","pypi"),("pillow","pypi"),
        ("cryptography","pypi"),("numpy","pypi"),("werkzeug","pypi"),("sqlalchemy","pypi")]
FILLER = [(f"lib-{e}-{i}", e) for e in ("maven","npm","pypi") for i in range(1,40)]
POOL = REAL + FILLER

def ver(): return f"{random.randint(0,4)}.{random.randint(0,20)}.{random.randint(0,15)}"
def recent(): return (TODAY - timedelta(days=random.randint(20,700))).isoformat()
def stale(): return (TODAY - timedelta(days=random.randint(760,2300))).isoformat()
def purl(e,n,v): return f"pkg:{e}/{n}@{v}"
def sev(c): return "critical" if c>=9 else "high" if c>=7 else "medium" if c>=4 else "low"

APP=["payments-api","auth-service","customer-portal","mobile-gateway","reporting-svc",
     "ledger-core","notif-service","kyc-onboarding","internal-tools","fraud-engine"]
CRIT=["critical","critical","high","high","medium","critical","medium","high","low","high"]
OWN=["Payments","IAM","Digital","Mobile","Data","Core Banking","Platform","Compliance","IT","Risk"]
applications=[{"app_id":f"app-{i+1:02d}","name":APP[i],"business_criticality":CRIT[i],
               "owner":f"{OWN[i]} Team","distribution":"proprietary"} for i in range(10)]

def make_cve(idx, lib, eco, v, cvss, kev=False, patch=None):
    if patch is None: patch = random.random()<0.6
    fixed=None
    if patch:
        p=[int(x) for x in v.split(".")]; p[-1]+=random.randint(1,4); fixed=".".join(map(str,p))
    epss=round(min(0.98,(0.85 if kev else 0.0)+random.random()*(0.15 if kev else 0.5)),4)
    cid = "CVE-2021-44228" if idx==0 else f"CVE-2026-{1000+idx}"
    return {"cve_id":cid,"library":lib,"ecosystem":eco,"affected_versions":[v],
            "cvss":cvss,"severity":sev(cvss),
            "cwe":random.choice(["CWE-502","CWE-79","CWE-89","CWE-22","CWE-400","CWE-787"]),
            "patch_available":patch,"fixed_version":fixed,"epss":epss,"kev":kev,
            "published":(TODAY-timedelta(days=random.randint(30,1600))).isoformat(),
            "description":f"Vulnerability in {lib} {v} ({sev(cvss)})."}

vuln_db=[]; planted={}; cc=1; gid=0
planted[("log4j-core","2.14.1")]=make_cve(0,"log4j-core","maven","2.14.1",10.0,kev=True,patch=True)
vuln_db.append(planted[("log4j-core","2.14.1")])

dep_rows=[]; label_rows=[]
def counts(i):
    um=8 if i<5 else 7
    return {"vulnerable":9,"transitive_vuln":5,"unmaintained":um,"license_conflict":6,
            "clean":50-9-5-um-6}

for ai,app in enumerate(applications):
    aid=app["app_id"]; ct=counts(ai); deps=[]
    for _ in range(22):
        n,e=random.choice(POOL); gid+=1
        deps.append({"dep_id":f"d{gid}","library":n,"eco":e,"version":ver(),
                     "type":"direct","parent":aid,"depth":0})
    for _ in range(28):
        par=random.choice([d for d in deps if d["depth"]<3]); n,e=random.choice(POOL); gid+=1
        deps.append({"dep_id":f"d{gid}","library":n,"eco":e,"version":ver(),
                     "type":"transitive","parent":par["dep_id"],"depth":par["depth"]+1})
    directs=[d for d in deps if d["type"]=="direct"]
    trans=[d for d in deps if d["type"]=="transitive"]
    random.shuffle(directs); random.shuffle(trans)
    assign={}
    if ai in (0,2,5):  # log4j-core@2.14.1 shared as a buried transitive dep across 3 apps (the Log4Shell premise)
        deep=max(trans,key=lambda d:d["depth"])
        deep["library"],deep["eco"],deep["version"]=("log4j-core","maven","2.14.1")
        assign[deep["dep_id"]]="transitive_vuln"; trans=[d for d in trans if d is not deep]
        ct["transitive_vuln"]-=1
    for d in trans[:ct["transitive_vuln"]]: assign[d["dep_id"]]="transitive_vuln"
    trest=trans[ct["transitive_vuln"]:]
    for d in directs[:ct["vulnerable"]]: assign[d["dep_id"]]="vulnerable"
    drest=directs[ct["vulnerable"]:]
    pool=drest+trest; random.shuffle(pool)
    rem=(["unmaintained"]*ct["unmaintained"]+["license_conflict"]*ct["license_conflict"]
         +["clean"]*ct["clean"]); random.shuffle(rem)
    for d,s in zip(pool,rem): assign[d["dep_id"]]=s
    for d in deps:
        st=assign.get(d["dep_id"],"clean"); lib,eco,v=d["library"],d["eco"],d["version"]
        lic=random.choice(PERMISSIVE); last=recent(); rt,sv,ex="none","none","No issues detected."
        if st in ("vulnerable","transitive_vuln"):
            if (lib,v) not in planted:
                cv=round(random.choice([5.3,6.5,7.5,8.1,8.8,9.1,9.8]),1)
                planted[(lib,v)]=make_cve(cc,lib,eco,v,cv); cc+=1; vuln_db.append(planted[(lib,v)])
            cve=planted[(lib,v)]; sv=cve["severity"]
            rt="transitive_vulnerability" if st=="transitive_vuln" else "known_vulnerability"
            ch="buried transitive dependency" if st=="transitive_vuln" else "direct dependency"
            ex=f"{lib}@{v} has {cve['cve_id']} (CVSS {cve['cvss']}, EPSS {cve['epss']}{', CISA KEV' if cve['kev'] else ''}) as a {ch} at depth {d['depth']}."
        elif st=="license_conflict":
            lic=random.choice(STRONG+["NOASSERTION"]); sv="critical" if lic in STRONG else "high"
            rt="license_conflict"; ex=f"{lib} is {lic} in a proprietary app — {'viral copyleft' if lic in STRONG else 'undeclared license'} conflict."
        elif st=="unmaintained":
            last=stale(); sv="medium"; rt="unmaintained"
            yrs=round((TODAY-date.fromisoformat(last)).days/365,1)
            ex=f"{lib} last updated {yrs} years ago (>2y) — maintenance risk."
        d["license"],d["last_updated"]=lic,last
        dep_rows.append({"app_id":aid,"dep_id":d["dep_id"],"library_name":lib,"version":v,
                         "ecosystem":eco,"purl":purl(eco,lib,v),"license":lic,
                         "dependency_type":d["type"],"parent_id":d["parent"],"depth":d["depth"],
                         "last_updated":last})
        label_rows.append({"app_id":aid,"dep_id":d["dep_id"],"library_name":lib,"version":v,
                           "risk_status":st,"risk_type":rt,"severity":sv,"explanation":ex})

# keep labels consistent: non-vuln deps must match NO cve
pk=set(planted.keys()); by={r["dep_id"]:r for r in dep_rows}
for lr in label_rows:
    if lr["risk_status"] in ("vulnerable","transitive_vuln"): continue
    if (lr["library_name"],lr["version"]) in pk:
        dr=by[lr["dep_id"]]; p=[int(x) for x in dr["version"].split(".")]; p[-1]+=5
        nv=".".join(map(str,p)); dr["version"]=nv; dr["purl"]=purl(dr["ecosystem"],dr["library_name"],nv); lr["version"]=nv
dep_keys={(r["library_name"],r["version"]) for r in dep_rows}
while len(vuln_db)<200:
    n,e=random.choice(POOL); v=ver()
    if (n,v) in planted or (n,v) in dep_keys: continue
    vuln_db.append(make_cve(cc,n,e,v,round(random.uniform(3.1,9.9),1))); cc+=1

json.dump(applications,open(f"{OUT}/applications.json","w"),indent=2)
json.dump(vuln_db,open(f"{OUT}/vulnerability_db.json","w"),indent=2)
json.dump(LICENSE_RULES,open(f"{OUT}/license_rules.json","w"),indent=2)
with open(f"{OUT}/sbom_dependencies.csv","w",newline="",encoding="utf-8") as f:
    w=csv.DictWriter(f,fieldnames=["app_id","dep_id","library_name","version","ecosystem",
        "purl","license","dependency_type","parent_id","depth","last_updated"]); w.writeheader(); w.writerows(dep_rows)
with open(f"{OUT}/dependency_labels.csv","w",newline="",encoding="utf-8") as f:
    w=csv.DictWriter(f,fieldnames=["app_id","dep_id","library_name","version","risk_status",
        "risk_type","severity","explanation"]); w.writeheader(); w.writerows(label_rows)

d=Counter(r["risk_status"] for r in label_rows); t=len(label_rows)
print(f"apps={len(applications)} deps={len(dep_rows)} cves={len(vuln_db)} licenses={len(LICENSE_RULES)}")
for k in ["vulnerable","license_conflict","unmaintained","transitive_vuln","clean"]:
    print(f"  {k:16} {d[k]:3}  ({d[k]/t*100:.1f}%)")
print("signature: log4j-core@2.14.1 / CVE-2021-44228 planted as a buried transitive dep in app-01, app-03, app-06")
