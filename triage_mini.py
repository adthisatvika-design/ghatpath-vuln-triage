import json
import re
from pathlib import Path

def load_sbom_parts(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [(c.get("name"), c.get("version")) for c in data.get("components", [])]

def parse_ver(v):
    # Split numeric/prerelease tokens so 1.10.0 > 1.9.3 and 4.0.0-rc.1 < 4.0.0
    main, sep, pre = v.partition("-")
    nums = [int(x) for x in re.findall(r"\d+", main)]
    if not sep:
        return (nums, (1, []))
    tokens = []
    for part in pre.split("."):
        tokens.append((0, int(part)) if part.isdigit() else (1, part))
    return (nums, (0, tokens))

def compare_versions(a, b):
    # Returns 1 if a > b, -1 if a < b, 0 if equal
    pa, pb = parse_ver(a), parse_ver(b)
    length = max(len(pa[0]), len(pb[0]))
    a_nums = pa[0] + [0] * (length - len(pa[0]))
    b_nums = pb[0] + [0] * (length - len(pb[0]))
    if a_nums != b_nums:
        return 1 if a_nums > b_nums else -1
    if pa[1] == pb[1]:
        return 0
    return 1 if pa[1] > pb[1] else -1

# Step 2: Read two SBOMs
for name in ["booking-web", "booking-api"]:
    sbom_path = Path("sboms") / f"{name}.cdx.json"
    if sbom_path.exists():
        parts = load_sbom_parts(sbom_path)
        print(f"=== {name} ({len(parts)} parts) ===")
        for pkg, ver in parts[:10]:
            print(f"  {pkg}: {ver}")

# Step 3: Load OPA advisories
opa = json.loads(Path("advisories/opa-feed.json").read_text(encoding="utf-8"))
advs = opa.get("advisories", [])
print(f"\n=== OPA advisories loaded: {len(advs)} ===")
for adv in advs[:5]:
    pkg = adv["affected"][0]["package"]["name"]
    events = adv["affected"][0]["ranges"][0]["events"]
    print(f"  {adv['id']} | {pkg} | {events}")

# Step 4: Test 6 version pairs
pairs = [
    ("1.10.0", "1.9.3"),
    ("2.0.0", "1.9.9"),
    ("4.0.0", "4.0.0-rc.1"),
    ("1.2.0", "1.2.0"),
    ("0.9.1", "1.0.0"),
    ("3.10.2", "3.2.9"),
]
print("\n=== Version comparison tests ===")
for a, b in pairs:
    res = compare_versions(a, b)
    symbol = ">" if res > 0 else ("<" if res < 0 else "==")
    print(f"  {a} {symbol} {b}")
