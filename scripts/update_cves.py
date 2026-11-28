#!/usr/bin/env python3
"""
VulnSVNC profil README'sindeki CVE tablosunu otomatik günceller.

- GitHub API ile kullanıcının `CVE-YYYY-NNNN` adlı tüm repolarını bulur
- Her reponun README.md'sinden başlık / CVSS skoru / hedef bilgisini çıkarır
- Varsa repodaki `cve.json` dosyasındaki alanları öncelikli kullanır
- `scripts/overrides.json` içindeki elle yazılmış değerler her şeyi ezer
- README'deki <!-- CVE-TABLE:START --> ... <!-- CVE-TABLE:END --> arasını,
  CVE sayısı rozetini, en yüksek CVSS rozetini ve typing satırını yeniler

Kullanım:
  python scripts/update_cves.py                 # GitHub API'den
  python scripts/update_cves.py --local ../dir  # yerel klonlardan (test için)
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

USER = os.environ.get("GH_USER", "VulnSVNC")
TOKEN = os.environ.get("GITHUB_TOKEN", "")
ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
OVERRIDES = Path(__file__).resolve().parent / "overrides.json"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
START, END = "<!-- CVE-TABLE:START -->", "<!-- CVE-TABLE:END -->"

SEVERITY_COLOR = {
    "CRITICAL": "critical",
    "HIGH": "F57C00",
    "MEDIUM": "FFB300",
    "LOW": "4CAF50",
    "NONE": "lightgrey",
}


# ---------------------------------------------------------------- GitHub API
def api(path):
    req = urllib.request.Request(f"https://api.github.com{path}")
    req.add_header("Accept", "application/vnd.github+json")
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def get_file(repo, path):
    try:
        data = api(f"/repos/{USER}/{repo}/contents/{path}")
        return base64.b64decode(data["content"]).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def list_cve_repos_remote():
    repos, page = [], 1
    while True:
        batch = api(f"/users/{USER}/repos?per_page=100&page={page}&type=owner")
        if not batch:
            break
        repos += batch
        page += 1
    out = []
    for r in repos:
        if not CVE_RE.match(r["name"]) or r.get("private") or r.get("archived"):
            continue
        out.append({
            "name": r["name"],
            "language": r.get("language") or "",
            "description": r.get("description") or "",
            "readme": get_file(r["name"], "README.md") or "",
            "meta": get_file(r["name"], "cve.json"),
        })
    return out


def list_cve_repos_local(base):
    ext_lang = {".py": "Python", ".c": "C", ".js": "JavaScript", ".sh": "Shell",
                ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".rs": "Rust"}
    out = []
    for d in sorted(Path(base).iterdir()):
        if not (d.is_dir() and CVE_RE.match(d.name)):
            continue
        langs = [ext_lang[f.suffix] for f in d.iterdir() if f.suffix in ext_lang]
        meta = d / "cve.json"
        out.append({
            "name": d.name,
            "language": max(set(langs), key=langs.count) if langs else "",
            "description": "",
            "readme": (d / "README.md").read_text("utf-8", "replace") if (d / "README.md").exists() else "",
            "meta": meta.read_text("utf-8") if meta.exists() else None,
        })
    return out


# ---------------------------------------------------------------- parsing
SCORE_RE = re.compile(
    r"(?<![\d.])(\d{1,2}\.\d)\s*\**\s*\(\s*(critical|high|medium|low|none)\s*\)", re.I)
TITLE_RE = re.compile(r"^#\s+CVE-\d{4}-\d+\s*(?:—|–|--|-|:)\s*(.+?)\s*$", re.M)
PROJECT_RE = re.compile(r"^\|\s*\**(?:Project|Proje|Product|Ürün|Hedef|Target)\**\s*\|\s*(.+?)\s*\|", re.M | re.I)


def severity_of(score):
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def parse_readme(text):
    info = {}
    m = SCORE_RE.search(text)
    if m:
        info["cvss"] = float(m.group(1))
    m = PROJECT_RE.search(text)
    if m:
        info["target"] = re.split(r"\s+[—(]", m.group(1).strip("* `"))[0].strip()
    m = TITLE_RE.search(text)
    if m:
        title = m.group(1).strip()
        paren = re.search(r"\(([^()]+)\)\s*$", title)
        if paren:
            word = paren.group(1).strip()
            # "(XSS)", "(RCE)" gibi kısaltmalar hedef değil, zafiyet adının parçası
            if not re.fullmatch(r"[A-Z0-9/-]{2,6}", word):
                info.setdefault("target", word)
                title = title[: paren.start()].strip()
        title = re.sub(r"\s*PoC\s*(&|ve|and)\s*Write-?up\s*$", "", title, flags=re.I).strip(" —-")
        info["vuln"] = title
    return info


def build_entries(repos, overrides):
    entries = []
    for r in repos:
        name = r["name"].upper()
        e = {"cve": name, "repo": r["name"], "language": r["language"],
             "target": r["description"] or "—", "vuln": "—", "cvss": None}
        e.update(parse_readme(r["readme"]))
        if r["meta"]:
            try:
                e.update({k: v for k, v in json.loads(r["meta"]).items() if v not in (None, "")})
            except json.JSONDecodeError:
                print(f"::warning::{r['name']}/cve.json okunamadı", file=sys.stderr)
        e.update(overrides.get(name, {}))
        if e["cvss"] is None:
            print(f"::warning::{name}: CVSS skoru bulunamadı", file=sys.stderr)
        entries.append(e)
    # en yüksek CVSS üstte, eşitse yeni CVE üstte
    entries.sort(key=lambda e: (-(e["cvss"] or 0), e["cve"]))
    return entries


# ---------------------------------------------------------------- rendering
def badge(score):
    if score is None:
        return "—"
    sev = severity_of(score)
    return f"![CVSS](https://img.shields.io/badge/{score:.1f}-{sev}-{SEVERITY_COLOR[sev]}?style=flat-square)"


def render_table(entries):
    lines = ["| # | CVE | Hedef | Zafiyet | CVSS | Dil | Repo |",
             "|---|-----|-------|---------|------|-----|------|"]
    for i, e in enumerate(entries, 1):
        lines.append(
            f"| {i} | **{e['cve']}** | {e['target']} | {e['vuln']} | {badge(e['cvss'])} | "
            f"{e['language'] or '—'} | [PoC & Write-up](https://github.com/{USER}/{e['repo']}) |")
    return "\n".join(lines)


def update_readme(text, entries):
    table = render_table(entries)
    if START in text and END in text:
        text = re.sub(re.escape(START) + r".*?" + re.escape(END),
                      f"{START}\n{table}\n{END}", text, flags=re.S)
    else:
        sys.exit(f"README'de {START} / {END} işaretleri bulunamadı.")

    n = len(entries)
    top = max((e["cvss"] for e in entries if e["cvss"] is not None), default=None)
    text = re.sub(r"(badge/CVEs-)\d+(-)", rf"\g<1>{n}\g<2>", text)
    text = re.sub(r"(;)\d+(\+CVE)", rf"\g<1>{n}\g<2>", text)
    if top is not None:
        sev = severity_of(top)
        text = re.sub(r"(badge/Highest_CVSS-)[\d.]+-[A-Za-z0-9]+",
                      rf"\g<1>{top:.1f}-{SEVERITY_COLOR[sev]}", text)
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", help="CVE repolarının klonlandığı klasör (test)")
    ap.add_argument("--dry-run", action="store_true", help="dosyaya yazma, çıktıyı göster")
    args = ap.parse_args()

    overrides = json.loads(OVERRIDES.read_text("utf-8")) if OVERRIDES.exists() else {}
    overrides = {k.upper(): v for k, v in overrides.items() if not k.startswith("_")}
    repos = list_cve_repos_local(args.local) if args.local else list_cve_repos_remote()
    entries = build_entries(repos, overrides)

    old = README.read_text("utf-8")
    new = update_readme(old, entries)
    if args.dry_run:
        print(render_table(entries))
        return
    if new != old:
        README.write_text(new, "utf-8")
        print(f"README güncellendi ({len(entries)} CVE).")
    else:
        print("Değişiklik yok.")


if __name__ == "__main__":
    main()
