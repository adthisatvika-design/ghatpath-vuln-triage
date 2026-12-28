import csv
import json
import re
from pathlib import Path

def norm_name(s):
    return re.sub(r"[-_.]+", "-", (s or "").strip().lower())

def parse_ver(v):
    main, sep, pre = (v or "").partition("-")
    nums = [int(x) for x in re.findall(r"\d+", main)]
    if not sep:
        return (nums, (1, []))
    tokens = [(0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")]
    return (nums, (0, tokens))

def cmp_ver(a, b):
    pa, pb = parse_ver(a), parse_ver(b)
    n = max(len(pa[0]), len(pb[0]))
    an = pa[0] + [0] * (n - len(pa[0]))
    bn = pb[0] + [0] * (n - len(pb[0]))
    if an != bn:
        return 1 if an > bn else -1
    if pa[1] == pb[1]:
        return 0
    return 1 if pa[1] > pb[1] else -1

# Load exploited IDs / aliases if present
exploited_ids = set()
exp_path = Path("advisories/exploited.csv")
if exp_path.exists():
    with exp_path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            for val in row.values():
                if val and val.strip().startswith(("OPA-", "CVE-", "GHSA-")):
                    exploited_ids.add(val.strip())

# Load internet-exposed hints from assets.csv
exposed_terms = set()
assets_path = Path("assets.csv")
if assets_path.exists():
    with assets_path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            blob = " ".join(str(v or "") for v in row.values()).lower()
            if any(k in blob for k in ("internet", "public", "external", "dmz", "edge", "exposed")):
                for app in ("booking-web", "booking-api", "payments", "kiosk", "depot", "ops"):
                    if app in blob:
                        exposed_terms.add(app)

# Index OPA advisories by normalized package name
opa = json.loads(Path("advisories/opa-feed.json").read_text(encoding="utf-8"))
by_pkg = {}
for adv in opa.get("advisories", []):
    if adv.get("withdrawn"):
        continue
    for aff in adv.get("affected", []):
        pkg = norm_name(aff.get("package", {}).get("name", ""))
        fixed = None
        intro = "0"
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
        by_pkg.setdefault(pkg, []).append((adv.get("id"), adv.get("summary", ""), intro, fixed))

findings = []
for app in ["booking-web", "booking-api"]:
    p = Path("sboms") / f"{app}.cdx.json"
    if not p.exists():
        continue
    data = json.loads(p.read_text(encoding="utf-8"))
    for comp in data.get("components", []):
        name = comp.get("name", "")
        ver = comp.get("version", "")
        for adv_id, summary, intro, fixed in by_pkg.get(norm_name(name), []):
            after_intro = True if intro == "0" else cmp_ver(ver, intro) >= 0
            before_fix = True if not fixed else cmp_ver(ver, fixed) < 0
            if after_intro and before_fix:
                is_exp = adv_id in exploited_ids
                is_pub = any(t in app for t in exposed_terms) or app == "booking-web"
                findings.append((
                    0 if is_exp else 1,
                    0 if is_pub else 1,
                    app, name, ver, adv_id, fixed or "check advisory", summary
                ))

findings.sort(key=lambda x: (x[0], x[1], x[2], x[5]))
print(f"Total matches: {len(findings)}")
for exp_f, pub_f, app, name, ver, adv_id, fixed, summary in findings[:25]:
    tag = f"[EXP={exp_f==0},PUB={pub_f==0}]"
    print(f"{tag:18} {app:12} {name:18} {ver:12} {adv_id:15} -> {fixed}")
