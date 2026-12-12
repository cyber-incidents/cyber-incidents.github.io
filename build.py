"""Build the site: incidents/*.toml + logos/* -> _site/. Standard library only.

    python build.py          validate and build
    python build.py --check  validate only
"""

import json
import re
import shutil
import sys
import tomllib
from datetime import date
from html import escape
from itertools import groupby
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent
OUT = ROOT / "_site"
SITE = "https://cyber-incidents.github.io"
REPO = "https://github.com/cyber-incidents/cyber-incidents.github.io"

TYPES = {
    "supply-chain", "data-breach", "ransomware", "credential-theft", "extortion",
    "vulnerability", "misconfiguration", "account-takeover", "crypto-theft",
    "espionage", "insider", "other",
}
SOURCE_KINDS = {"official", "advisory", "research", "news", "tweet", "discussion"}
TEXT_FIELDS = ("title", "company", "domain", "date", "type", "summary")
FIELDS = {*TEXT_FIELDS, "logo", "disclosed", "impact", "cause", "ai", "status", "cves",
          "techniques", "lessons", "timeline", "updates", "sources"}
STATUSES = {"confirmed", "claimed", "disputed"}
SLUG = re.compile(r"\d{4}-\d{2}-[a-z0-9]+(-[a-z0-9]+)*")


def valid_date(value):
    """Accept YYYY-MM-DD, or YYYY-MM when the day is not public."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}(-\d{2})?", value):
        return False
    try:
        date.fromisoformat(value if len(value) == 10 else value + "-01")
    except ValueError:
        return False
    return True


def find_logo(name):
    for ext in ("svg", "png"):
        if (ROOT / "logos" / f"{name}.{ext}").exists():
            return f"{name}.{ext}"
    return None


def validate(slug, data):
    errors = []
    if not SLUG.fullmatch(slug):
        errors.append("file name must look like 2026-05-company-name.toml")
    for key in data.keys() - FIELDS:
        errors.append(f"unknown field: {key}")
    for key in TEXT_FIELDS:
        if not isinstance(data.get(key), str) or not data[key].strip():
            errors.append(f"missing or empty: {key}")
    for key in ("impact", "cause", "ai"):
        if key in data and (not isinstance(data[key], str) or not data[key].strip()):
            errors.append(f"{key} must be non-empty text; leave it out if unknown")
    for key in ("date", "disclosed"):
        if key in data and not valid_date(data[key]):
            errors.append(f"{key} must be a quoted YYYY-MM-DD or YYYY-MM")
    if valid_date(data.get("date")) and not slug.startswith(data["date"][:7]):
        errors.append("file name must start with the year and month of date")
    if "logo" in data and not (re.fullmatch(r"[a-z0-9.-]+", str(data["logo"])) and find_logo(data["logo"])):
        errors.append("logo must name a file in logos/, without the extension")
    if data.get("type") not in TYPES:
        errors.append(f"type must be one of: {', '.join(sorted(TYPES))}")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]+", str(data.get("domain", ""))):
        errors.append("domain must be a bare domain such as example.com")
    if data.get("status") not in STATUSES:
        errors.append(f"status must be one of: {', '.join(sorted(STATUSES))}")
    for item in data.get("techniques", []):
        if not {"name", "detail"} <= item.keys() <= {"name", "detail", "attack"}:
            errors.append(f"technique needs name and detail (optional: attack): {item}")
        elif "attack" in item and not re.fullmatch(r"T\d{4}(\.\d{3})?", item["attack"]):
            errors.append(f"attack must be a MITRE ATT&CK technique id: {item['attack']}")
    for item in data.get("lessons", []):
        if not isinstance(item, str) or not item.strip():
            errors.append("lessons must be a list of non-empty text")
    for cve in data.get("cves", []):
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve)):
            errors.append(f"bad CVE id: {cve}")
    for key in ("timeline", "updates"):
        for item in data.get(key, []):
            if item.keys() != {"date", "event"} or not valid_date(item["date"]):
                errors.append(f"{key} entries need a valid date and an event: {item}")
    if not data.get("sources"):
        errors.append("at least one source is required")
    for source in data.get("sources", []):
        if not {"kind", "title", "url"} <= source.keys() <= {"kind", "title", "url", "publisher", "date"}:
            errors.append(f"source needs kind, title, url (optional: publisher, date): {source}")
            continue
        url = urlsplit(source["url"])
        if url.scheme not in ("http", "https") or not url.netloc:
            errors.append(f"bad source url: {source['url']}")
        if source["kind"] not in SOURCE_KINDS:
            errors.append(f"source kind must be one of: {', '.join(sorted(SOURCE_KINDS))}")
        if "date" in source and not valid_date(source["date"]):
            errors.append(f"bad source date: {source['date']}")
    return errors


def load():
    incidents, failed = [], False
    for path in sorted((ROOT / "incidents").glob("*.toml")):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            errors = validate(path.stem, data)
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
            errors = [str(error)]
        for error in errors:
            print(f"{path.relative_to(ROOT)}: {error}", file=sys.stderr)
        if errors:
            failed = True
        else:
            incidents.append({"slug": path.stem, **data, "logo": find_logo(data.get("logo", data["domain"]))})
    if failed:
        sys.exit(1)
    return sorted(incidents, key=lambda i: (i["date"], i["slug"]), reverse=True)


def page(title, description, path, body):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title>
<meta name="description" content="{escape(description)}">
<meta property="og:title" content="{escape(title)}">
<meta property="og:description" content="{escape(description)}">
<link rel="canonical" href="{SITE}{path}">
<link rel="alternate" type="application/atom+xml" title="cyber-incidents" href="/feed.xml">
<link rel="icon" href="data:,">
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header><a href="/"><b>cyber-incidents</b></a> <nav><a href="/about/">about</a> <a href="/feed.xml">feed</a> <a href="/incidents.json">json</a> <a href="{REPO}">github</a></nav></header>
<main>
{body}
</main>
</body>
</html>
"""


def logo(incident):
    if incident["logo"]:
        return f'<img class="logo" src="/logos/{incident["logo"]}" alt="" width="20" height="20">'
    return f'<span class="logo" aria-hidden="true">{escape(incident["company"][0].upper())}</span>'


def paragraphs(text):
    return "\n".join(f"<p>{escape(' '.join(p.split()))}</p>" for p in re.split(r"\n\s*\n", text.strip()))


def dated_list(items):
    rows = "\n".join(
        f'<li><time>{t["date"]}</time> <span>{escape(t["event"])}</span></li>'
        for t in sorted(items, key=lambda t: t["date"])
    )
    return f'<ul class="list">\n{rows}\n</ul>'


def technique(t):
    link = ""
    if "attack" in t:
        url = "https://attack.mitre.org/techniques/" + t["attack"].replace(".", "/") + "/"
        link = f' <small><a href="{url}" rel="noopener">{t["attack"]}</a></small>'
    return f'<li><b>{escape(t["name"])}</b>{link}<br>{escape(t["detail"])}</li>'


def index_page(incidents):
    body = [
        "<h1>Publicly reported security incidents</h1>",
        f"<p>{len(incidents)} incidents, newest first. Every entry links to its sources.</p>",
    ]
    for year, group in groupby(incidents, key=lambda i: i["date"][:4]):
        body.append(f'<h2>{year}</h2>\n<ul class="list">')
        for i in group:
            body.append(
                f'<li><time>{i["date"]}</time> {logo(i)} <span><b>{escape(i["company"])}</b> '
                f'<a href="/incidents/{i["slug"]}/">{escape(i["title"])}</a> '
                f'<small>{i["type"]}{"" if i["status"] == "confirmed" else ", " + i["status"]}</small></span></li>'
            )
        body.append("</ul>")
    return page("cyber-incidents", "A public registry of reported security incidents, with sources.", "/", "\n".join(body))


def incident_page(i):
    facts = [("date", i["date"]), ("disclosed", i.get("disclosed")), ("type", i["type"]),
             ("status", i["status"]), ("cve", ", ".join(i.get("cves", [])))]
    body = [
        f'<p class="company">{logo(i)} <b>{escape(i["company"])}</b></p>',
        f'<h1>{escape(i["title"])}</h1>',
        "<dl>" + "".join(f"<dt>{k}</dt><dd>{escape(v)}</dd>" for k, v in facts if v) + "</dl>",
        paragraphs(i["summary"]),
    ]
    for key, heading in (("impact", "Impact"), ("cause", "Cause"), ("ai", "Role of AI")):
        if key in i:
            body.append(f"<h2>{heading}</h2>\n{paragraphs(i[key])}")
    if i.get("techniques"):
        body.append('<h2>Techniques</h2>\n<ol class="items">\n' + "\n".join(map(technique, i["techniques"])) + "\n</ol>")
    if i.get("timeline"):
        body.append("<h2>Timeline</h2>\n" + dated_list(i["timeline"]))
    if i.get("updates"):
        body.append("<h2>Updates</h2>\n" + dated_list(i["updates"]))
    if i.get("lessons"):
        rows = "\n".join(f"<li>{escape(text)}</li>" for text in i["lessons"])
        body.append(f'<h2>How to protect yourself</h2>\n<ul class="items">\n{rows}\n</ul>')
    rows = []
    for s in i["sources"]:
        meta = ", ".join(escape(s[k]) for k in ("publisher", "date") if s.get(k))
        rows.append(
            f'<li>[{s["kind"]}] <a href="{escape(s["url"])}" rel="noopener">{escape(s["title"])}</a>'
            + (f" <small>{meta}</small>" if meta else "") + "</li>"
        )
    body.append('<h2>Sources</h2>\n<ol class="items">\n' + "\n".join(rows) + "\n</ol>")
    body.append(f'<p><a href="{REPO}/edit/main/incidents/{i["slug"]}.toml">Correct or add to this entry</a></p>')
    return page(
        f'{i["company"]}: {i["title"]}', " ".join(i["summary"].split())[:200],
        f'/incidents/{i["slug"]}/', "\n".join(body),
    )


def about_page():
    return page("About | cyber-incidents", "What this registry is and how to add to it.", "/about/", f"""<h1>About</h1>
<p>This is an open registry of security incidents that have already been reported in public, from large companies to small startups and home labs.</p>
<p>Every entry needs at least one public source. Claims that have not been confirmed by the affected company are described as claims. Entries do not include stolen data, or links to it.</p>
<p>The point is to learn from them. Entries describe the techniques used, mapped to <a href="https://attack.mitre.org/">MITRE ATT&amp;CK</a> where one fits, and what you can do to protect yourself.</p>
<p>Status: <b>confirmed</b> means the affected company, project or an authority has acknowledged the incident; individual details may still be claims. <b>claimed</b> means it has not. <b>disputed</b> means the company denies it.</p>
<p>To add an incident or fix a mistake, <a href="{REPO}/blob/main/CONTRIBUTING.md">send a pull request</a> or <a href="{REPO}/issues">open an issue</a>. Each incident is one text file.</p>
<p>Logos and names belong to their owners and are used only to identify the company. Being listed is not a judgement: often the company was the victim, or disclosed the incident itself.</p>""")


def feed(incidents):
    # Atom needs full timestamps; a month-only date becomes the first of the month.
    def stamp(i):
        day = i.get("disclosed", i["date"])
        return (day if len(day) == 10 else day + "-01") + "T00:00:00Z"

    recent = sorted(incidents, key=stamp, reverse=True)[:50]
    entries = "".join(
        f'<entry><title>{escape(i["company"])}: {escape(i["title"])}</title>'
        f'<id>{SITE}/incidents/{i["slug"]}/</id><link href="{SITE}/incidents/{i["slug"]}/"/>'
        f'<updated>{stamp(i)}</updated><summary>{escape(" ".join(i["summary"].split()))}</summary></entry>\n'
        for i in recent
    )
    updated = stamp(recent[0]) if recent else "1970-01-01T00:00:00Z"
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">'
        f"<title>cyber-incidents</title><id>{SITE}/</id><link href=\"{SITE}/\"/>"
        f'<link rel="self" href="{SITE}/feed.xml"/><author><name>cyber-incidents</name></author>'
        f"<updated>{updated}</updated>\n{entries}</feed>\n"
    )


def write(path, content):
    target = OUT / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def main():
    incidents = load()
    if "--check" in sys.argv:
        print(f"{len(incidents)} incidents ok")
        return
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.copytree(ROOT / "logos", OUT / "logos")
    shutil.copy(ROOT / "style.css", OUT / "style.css")
    write("index.html", index_page(incidents))
    write("about/index.html", about_page())
    write("404.html", page("Not found | cyber-incidents", "Page not found.", "/404.html", '<h1>Not found</h1>\n<p><a href="/">All incidents</a></p>'))
    for incident in incidents:
        write(f'incidents/{incident["slug"]}/index.html', incident_page(incident))
    write("incidents.json", json.dumps(incidents, indent=2, ensure_ascii=False) + "\n")
    write("feed.xml", feed(incidents))
    print(f"built {len(incidents)} incidents in {OUT}")


if __name__ == "__main__":
    main()
