#!/usr/bin/env python3
"""Build standalone credential pages from a private, explicitly approved manifest."""
import argparse, datetime as dt, hashlib, html, json, re, shutil
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

ROOT = Path(__file__).resolve().parents[1]
ESC = lambda v: html.escape(str(v), quote=True)

def validate(record, base):
    assert re.fullmatch(r"[a-f0-9]{32,64}", record["token"]), "Expected random hexadecimal token"
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,80}", record["id"]), "Invalid certificate ID"
    assert record["status"] in ("active", "revoked"), "Invalid status"
    assert isinstance(record["hours"], (int, float)) and 0 < record["hours"] <= 10000
    for key in ("recipient", "title_pl", "title_en"):
        assert isinstance(record[key], str) and record[key].strip()
    start, end, issue = (dt.date.fromisoformat(record[k]) for k in ("start", "end", "issued"))
    assert start <= end <= issue, "Invalid dates"
    for lang in ("pl", "en"):
        for ext, magic in (("png", b"\x89PNG\r\n\x1a\n"), ("pdf", b"%PDF-")):
            path = base / record["assets"][lang][ext]
            with path.open("rb") as f:
                assert f.read(len(magic)) == magic, f"Invalid {ext}: {path}"
    return issue

def make_page(c, lang, base_url, issue):
    en = lang == "en"
    label = lambda pl, eng: eng if en else pl
    root = "../../../" if en else "../../"
    relative = "../" if en else "./"
    url = urljoin(base_url, f"certificates/{c['token']}/" + ("en/" if en else ""))
    asset_url = urljoin(base_url, f"certificates/{c['token']}/certificate-{lang}.png")
    title = c["title_en" if en else "title_pl"]
    issuer = "Alleosterix"
    active = c["status"] == "active"
    li = "https://www.linkedin.com/profile/add?" + urlencode({"startTask":"CERTIFICATION_NAME","name":title,"organizationName":issuer,"issueYear":issue.year,"issueMonth":issue.month,"certId":c["id"],"certUrl":url})
    share = "https://www.linkedin.com/sharing/share-offsite/?" + urlencode({"url":url})
    status = label("Certyfikat aktywny","Active credential") if active else label("Certyfikat unieważniony","Revoked credential")
    desc = f'{c["recipient"]} — {title} | Alleosterix · {status}'
    action = f'<a class="button primary" href="{ESC(li)}">{label("Dodaj do profilu LinkedIn","Add to LinkedIn profile")}</a><a class="button secondary" href="{ESC(share)}">{label("Udostępnij na LinkedIn","Share on LinkedIn")}</a>' if active else ""
    downloads = f'<a class="button secondary" href="{relative}certificate-{lang}.pdf" download>PDF</a><a class="button secondary" href="{relative}certificate-{lang}.png" download>PNG</a>' if active else ""
    preview = f'<img class="certificate-image" src="{relative}certificate-{lang}.png" alt="{ESC(desc)}">' if active else f'<div class="panel">{label("Wystawca oznaczył certyfikat jako unieważniony.","The issuer has marked this credential as revoked.")}</div>'
    rows = [(label("Uczestnik","Recipient"),c["recipient"]),(label("Szkolenie","Training"),title),(label("Numer certyfikatu","Credential ID"),c["id"]),(label("Wystawca","Issuer"),issuer),(label("Data wydania","Issue date"),c["issued"]),(label("Termin szkolenia","Training dates"),c["start"]+" – "+c["end"]),(label("Czas szkolenia","Duration"),str(c["hours"])+label(" godz."," hours"))]
    details = "".join(f"<dt>{ESC(k)}</dt><dd>{ESC(v)}</dd>" for k,v in rows)
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>{ESC(desc)}</title><meta property="og:title" content="{ESC(desc)}"><meta property="og:description" content="{ESC(status)}"><meta property="og:type" content="website"><meta property="og:url" content="{ESC(url)}">{f'<meta property="og:image" content="{ESC(asset_url)}">' if active else ''}<link rel="canonical" href="{ESC(url)}"><link rel="stylesheet" href="{root}assets/site.css"><link rel="icon" href="{root}assets/symbol.png"></head>
<body><header class="header"><div class="shell nav"><a href="{root}" class="brand"><img src="{root}assets/symbol.png" alt=""><img src="{root}assets/wordmark.png" alt="Alleosterix"></a><nav><a href="{root}certificates/">{label("Weryfikacja","Verification")}</a><a href="{root}#about">{label("O mnie","About")}</a></nav></div></header>
<main class="shell page"><span class="status{'' if active else ' revoked'}">{status}</span><h1>{ESC(c["recipient"])}</h1><p class="lead">{ESC(title)}</p><div class="switch"><a href="{relative}">PL</a><a href="{relative}en/">EN</a></div>
<div class="certificate-layout">{preview}<section class="details"><dl>{details}</dl><div class="actions">{downloads}{action}</div><p class="note">{label("Weryfikacja na podstawie danych opublikowanych przez wystawcę. To nie jest podpis kwalifikowany.","Verification based on issuer-published information. Not a qualified digital signature.")}</p></section></div></main><footer class="shell footer"><span>© Alleosterix · Mikołaj Zieliński</span><a href="{root}">{label("Strona główna","Home")}</a></footer></body></html>"""

def build(manifest, output, base_url):
    u = urlsplit(base_url)
    if u.scheme != "https" or not u.netloc or u.query or u.fragment:
        raise ValueError("Provide a public HTTPS base URL.")
    base_url = base_url.rstrip("/") + "/"
    records = json.loads(manifest.read_text(encoding="utf-8"))["credentials"]
    approved = [r for r in records if r.get("publish") is True]
    seen_tokens, seen_ids = set(), set()
    for r in approved:
        validate(r, manifest.parent)
        if r["token"] in seen_tokens or r["id"] in seen_ids:
            raise ValueError("Duplicate token or certificate ID")
        seen_tokens.add(r["token"]); seen_ids.add(r["id"])
    for r in approved:
        issue = validate(r, manifest.parent)
        dest = output / r["token"]
        (dest / "en").mkdir(parents=True, exist_ok=True)
        hashes = {}
        for lang in ("pl", "en"):
            for ext in ("pdf","png"):
                name = f"certificate-{lang}.{ext}"
                file = dest / name
                if r["status"] == "active":
                    shutil.copyfile(manifest.parent / r["assets"][lang][ext], file)
                    hashes[name] = hashlib.sha256(file.read_bytes()).hexdigest()
                elif file.exists():
                    file.unlink()
        (dest / "credential.json").write_text(json.dumps({"token":r["token"],"id":r["id"],"status":r["status"],"sha256":hashes}, indent=2),encoding="utf-8")
        (dest / "index.html").write_text(make_page(r,"pl",base_url,issue),encoding="utf-8")
        (dest / "en" / "index.html").write_text(make_page(r,"en",base_url,issue),encoding="utf-8")
    print(f"Generated {len(approved)} approved credential(s). No unapproved records published.")

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest",type=Path)
    parser.add_argument("--base-url",required=True)
    parser.add_argument("--output",type=Path,default=ROOT/"docs"/"certificates")
    a=parser.parse_args()
    build(a.manifest.resolve(),a.output.resolve(),a.base_url)
