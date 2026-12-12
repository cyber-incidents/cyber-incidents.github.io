"""Build the site: incidents/*.toml + logos/* -> _site/. Standard library only.

    python build.py          validate and build
    python build.py --check  validate only
"""

import json
import re
import shutil
import sys
import tomllib
import unicodedata
from collections import Counter
from datetime import date
from html import escape, unescape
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
GUIDE_TAGS = {"h1", "h2", "p", "ul", "ol", "li", "b", "code", "pre", "a", "small", "img"}
GUIDE = ("introduction", "cloud", "network", "data", "secrets", "ci", "code", "dependencies", "app",
         "vendors", "accounts", "laptops", "agentic-coding", "detection", "ai-attacks", "ai-investigation",
         "response", "reproducible-builds")
MAX_TEXT = 10_000
MAX_LOGO_BYTES = 100_000
CURRENT = ' aria-current="page"'
STATUSES = {"confirmed", "claimed", "disputed"}
SLUG = re.compile(r"[0-9]{4}-[0-9]{2}-[a-z0-9]+(-[a-z0-9]+)*")


def valid_date(value):
    """Accept YYYY-MM-DD, or YYYY-MM when the day is not public."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}(-[0-9]{2})?", value):
        return False
    try:
        date.fromisoformat(value if len(value) == 10 else value + "-01")
    except ValueError:
        return False
    return True


def find_logo(name):
    """Only plain PNG files directly in logos/ are ever published."""
    path = ROOT / "logos" / f"{name}.png"
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_LOGO_BYTES:
        return None
    with path.open("rb") as file:
        return path.name if file.read(8) == b"\x89PNG\r\n\x1a\n" else None


def is_text(value):
    """Non-empty text without control, zero-width or text-direction characters."""
    return (
        isinstance(value, str) and bool(value.strip()) and len(value) <= MAX_TEXT
        and not any(unicodedata.category(c) in ("Cc", "Cf", "Cn") and c != "\n" for c in value)
    )


def valid_url(value):
    if not is_text(value) or re.search(r"\s", value):
        return False
    try:
        url = urlsplit(value)
        return url.scheme == "https" and bool(url.hostname) and "@" not in url.netloc and url.port in (None, 443)
    except ValueError:
        return False


def check_tables(data, key, required, optional, errors):
    """Return the well-formed tables under data[key], reporting the others."""
    items = data.get(key, [])
    if not isinstance(items, list):
        errors.append(f"{key} must be written as [[{key}]] blocks")
        return []
    good = []
    for item in items:
        if not isinstance(item, dict) or not required <= item.keys() <= required | optional:
            extra = f" (optional: {', '.join(sorted(optional))})" if optional else ""
            errors.append(f"{key} needs {', '.join(sorted(required))}{extra}: {item}")
        elif not all(is_text(value) for value in item.values()):
            errors.append(f"{key} fields must be non-empty text: {item}")
        elif "date" in item and not valid_date(item["date"]):
            errors.append(f"{key} has a bad date: {item['date']}")
        else:
            good.append(item)
    return good


def check_list(data, key, errors):
    items = data.get(key, [])
    if not isinstance(items, list) or not all(is_text(item) for item in items):
        errors.append(f"{key} must be a list of non-empty text")
        return []
    return items


def validate(slug, data):
    errors = []
    if not SLUG.fullmatch(slug):
        errors.append("file name must look like 2026-05-company-name.toml")
    for key in data.keys() - FIELDS:
        errors.append(f"unknown field: {key}")
    for key in (*TEXT_FIELDS, "status"):
        if not is_text(data.get(key)):
            errors.append(f"{key} is required and must be text")
    for key in ("impact", "cause", "ai", "logo", "disclosed"):
        if key in data and not is_text(data[key]):
            errors.append(f"{key} must be non-empty text; leave it out if unknown")
    if errors:
        return errors

    if len(data["title"]) > 80:
        errors.append("title must be at most 80 characters")
    for key in ("date", "disclosed"):
        if key in data and not valid_date(data[key]):
            errors.append(f"{key} must be a quoted YYYY-MM-DD or YYYY-MM")
    if not slug.startswith(data["date"][:7]):
        errors.append("file name must start with the year and month of date")
    if "disclosed" in data and data["disclosed"][:7] < data["date"][:7]:
        errors.append("disclosed is earlier than date")
    if data["type"] not in TYPES:
        errors.append(f"type must be one of: {', '.join(sorted(TYPES))}")
    if data["status"] not in STATUSES:
        errors.append(f"status must be one of: {', '.join(sorted(STATUSES))}")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]+", data["domain"]):
        errors.append("domain must be a bare domain such as example.com")
    if "logo" in data and not (re.fullmatch(r"[a-z0-9.-]+", data["logo"]) and find_logo(data["logo"])):
        errors.append("logo must name a PNG in logos/, without the extension")

    for cve in check_list(data, "cves", errors):
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
            errors.append(f"bad CVE id: {cve}")
    if not check_list(data, "lessons", errors):
        errors.append("at least one lesson is required")
    for item in check_tables(data, "techniques", {"name", "detail"}, {"attack"}, errors):
        if "attack" in item and not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", item["attack"]):
            errors.append(f"attack must be a MITRE ATT&CK technique id: {item['attack']}")
    for key in ("timeline", "updates"):
        check_tables(data, key, {"date", "event"}, set(), errors)

    sources = check_tables(data, "sources", {"kind", "title", "url"}, {"publisher", "date"}, errors)
    if not data.get("sources"):
        errors.append("at least one source is required")
    for source in sources:
        if not valid_url(source["url"]):
            errors.append(f"source url must be a plain https link: {source['url']}")
        if source["kind"] not in SOURCE_KINDS:
            errors.append(f"source kind must be one of: {', '.join(sorted(SOURCE_KINDS))}")
    urls = [source["url"] for source in sources]
    for url in {url for url in urls if urls.count(url) > 1}:
        errors.append(f"source listed twice: {url}")
    return errors


def load():
    incidents, failed = [], False
    for path in sorted((ROOT / "incidents").iterdir()):
        try:
            if path.suffix != ".toml" or path.is_symlink() or not path.is_file():
                raise ValueError("only .toml files belong in incidents/")
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            errors = validate(path.stem, data)
        except ValueError as error:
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


def page(title, description, path, body, css=""):
    tabs = " ".join(
        f'<a href="/{tab}/"{CURRENT if path.startswith(f"/{tab}/") else ""}>{tab}</a>' for tab in ("guide", "about")
    )
    css = f' class="{css}"' if css else ""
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
<body{css}>
<header><a href="/"><b>cyber-incidents</b></a> <nav>{tabs} <a href="{REPO}">github</a></nav></header>
<main>
{body}
</main>
</body>
</html>
"""


def logo(incident):
    if incident["logo"]:
        return f'<img class="logo" src="/logos/{escape(incident["logo"])}" alt="" width="20" height="20">'
    return f'<span class="logo" aria-hidden="true">{escape(incident["company"][0].upper())}</span>'


def paragraphs(text):
    return "\n".join(f"<p>{escape(' '.join(p.split()))}</p>" for p in re.split(r"\n\s*\n", text.strip()))


def dated_list(items):
    rows = "\n".join(
        f'<li><time>{escape(t["date"])}</time> <span>{escape(t["event"])}</span></li>'
        for t in sorted(items, key=lambda t: t["date"])
    )
    return f'<ul class="list">\n{rows}\n</ul>'


def technique(t):
    link = ""
    if "attack" in t:
        url = "https://attack.mitre.org/techniques/" + t["attack"].replace(".", "/") + "/"
        link = f' <small><a href="{escape(url)}" rel="noopener">{escape(t["attack"])}</a></small>'
    return f'<li><b>{escape(t["name"])}</b>{link}<br>{escape(t["detail"])}</li>'


def incident_list(incidents):
    body = []
    for year, group in groupby(incidents, key=lambda i: i["date"][:4]):
        body.append(f'<h2>{year}</h2>\n<ul class="list">')
        for i in group:
            status = "" if i["status"] == "confirmed" else f', {escape(i["status"])}'
            body.append(
                f'<li><time>{escape(i["date"])}</time> {logo(i)} <span><b>{escape(i["company"])}</b> '
                f'<a href="/incidents/{escape(i["slug"])}/">{escape(i["title"])}</a> '
                f'<small>{escape(i["type"])}{status}</small></span></li>'
            )
        body.append("</ul>")
    return "\n".join(body)


def index_page(incidents):
    counts = Counter(i["type"] for i in incidents)
    types = ", ".join(f'<a href="/type/{escape(t)}/">{escape(t)}</a>&nbsp;({n})' for t, n in counts.most_common())
    body = (
        "<h1>Publicly reported security incidents</h1>\n"
        f"<p>{len(incidents)} incidents, newest first. Every entry links to its sources.</p>\n"
        f'<p>By type: {types}</p>\n{incident_list(incidents)}'
    )
    return page("cyber-incidents: publicly reported security incidents", "A public registry of reported security incidents, with sources.", "/", body)


def type_page(name, incidents):
    body = (
        f"<h1>Incidents by type: {escape(name)}</h1>\n"
        f'<p>{len(incidents)} of them, newest first. <a href="/">All incidents</a></p>\n{incident_list(incidents)}'
    )
    return page(f"{name} incidents | cyber-incidents", f"Publicly reported {name} incidents, with sources.", f"/type/{name}/", body)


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
        site = urlsplit(s["url"]).hostname.removeprefix("www.")
        meta = ", ".join(escape(text) for text in (s.get("publisher"), site, s.get("date")) if text)
        rows.append(
            f'<li>[{escape(s["kind"])}] <a href="{escape(s["url"])}" rel="noopener">{escape(s["title"])}</a>'
            f" <small>{meta}</small></li>"
        )
    body.append('<h2>Sources</h2>\n<ol class="items">\n' + "\n".join(rows) + "\n</ol>")
    body.append(f'<p><a href="{REPO}/edit/main/incidents/{i["slug"]}.toml">Correct or add to this entry</a></p>')
    return page(
        f'{i["company"]}: {i["title"]}', " ".join(i["summary"].split())[:200],
        f'/incidents/{i["slug"]}/', "\n".join(body),
    )


def load_guide():
    if {path.stem for path in (ROOT / "guide").iterdir()} != set(GUIDE):
        sys.exit("guide/ and the GUIDE list in build.py do not match")
    pages = []
    for name in GUIDE:
        path = ROOT / "guide" / f"{name}.html"
        body = path.read_text(encoding="utf-8")
        title = re.match(r"<h1>(.+?)</h1>\n<p>(.+?)</p>", body, re.S)
        if not title:
            sys.exit(f"{path.name}: must start with <h1> and then <p>")
        intro = " ".join(unescape(re.sub(r"<[^>]+>", "", title[2])).split())
        url = "/guide/" if name == "introduction" else f"/guide/{name}/"
        pages.append({"url": url, "title": unescape(title[1]), "intro": intro, "body": body})
    return pages


def check_guide(pages, incidents):
    known = {p["url"] for p in pages} | {f'/incidents/{i["slug"]}/' for i in incidents} | {"/", "/about/"}
    errors = []
    for p in pages:
        ids = re.findall(r'id="([^"]+)"', p["body"])
        errors += [f'{p["url"]}: duplicate id {i}' for i in {i for i in ids if ids.count(i) > 1}]
        for link in re.findall(r'href="([^"]*)"', p["body"]):
            if link.startswith("#"):
                good = link[1:] in ids
            elif link.startswith("/"):
                good = link in known
            else:
                good = valid_url(unescape(link))
            if not good:
                errors.append(f'{p["url"]}: bad link {link}')
        for image in re.findall(r"<img\b[^>]*>", p["body"]):
            src = re.search(r'src="/images/([a-z-]+\.svg)"', image)
            if not (src and (ROOT / "images" / src[1]).is_file() and re.search(r'alt="[^"]*\w[^"]*"', image)):
                errors.append(f'{p["url"]}: img needs a file in images/ and alt text: {image}')
        for tag in set(re.findall(r"<\s*([a-zA-Z0-9]+)", p["body"])) - GUIDE_TAGS:
            errors.append(f'{p["url"]}: tag not allowed: {tag}')
    if errors:
        sys.exit("\n".join(errors))


def guide_page(pages, number):
    this = pages[number]
    topics = "\n".join(
        f'<li><a href="{p["url"]}"{CURRENT if p is this else ""}>{escape(p["title"])}</a></li>'
        for p in pages
    )
    turn = []
    if number:
        turn.append(f'<a href="{pages[number - 1]["url"]}" rel="prev">&larr; {escape(pages[number - 1]["title"])}</a>')
    if number + 1 < len(pages):
        turn.append(f'<a class="next" href="{pages[number + 1]["url"]}" rel="next">{escape(pages[number + 1]["title"])} &rarr;</a>')
    body = (
        f'<article>\n<p class="jump"><a href="#topics">All topics</a></p>\n{this["body"]}\n<p class="turn">{" ".join(turn)}</p>\n</article>\n'
        f'<nav id="topics" aria-label="Guide topics">\n<ul>\n{topics}\n</ul>\n</nav>'
    )
    return page(f'{this["title"]} | cyber-incidents guide', this["intro"][:200], this["url"], body, "guide")


def about_page():
    return page("About | cyber-incidents", "What this registry is and how to add to it.", "/about/", f"""<h1>About</h1>
<p>This is an open registry of security incidents that have already been reported in public, from large companies to small startups and home labs.</p>
<p>Every entry needs at least one public source. Claims that have not been confirmed by the affected company are described as claims. Entries do not include stolen data, or links to it.</p>
<p>Status: <b>confirmed</b> means the affected company, project or an authority has acknowledged the incident; individual details may still be claims. <b>claimed</b> means it has not. <b>disputed</b> means the company denies it.</p>
<p>To add an incident or fix a mistake, <a href="{REPO}/blob/main/CONTRIBUTING.md">send a pull request</a> or <a href="{REPO}/issues">open an issue</a>. Each incident is one text file.</p>
<p>If an entry about you or your company is wrong, open an issue, or <a href="{REPO}/security/advisories/new">report it privately</a>. Both need a GitHub account.</p>
<p>The text is free to reuse under <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>, and the code under the MIT license.</p>
<p>Logos and names belong to their owners and are used only to identify the company. Being listed is not a judgement: often the company was the victim, or disclosed the incident itself.</p>""")


def last_changed(i):
    """The newest public development: the latest update, or else when it was disclosed."""
    return max([i.get("disclosed", i["date"]), *(u["date"] for u in i.get("updates", []))])


def sitemap(incidents, guide):
    paths = ["/", "/about/", *(p["url"] for p in guide), *sorted({f'/type/{i["type"]}/' for i in incidents}), *(f'/incidents/{i["slug"]}/' for i in incidents)]
    urls = "".join(f"<url><loc>{SITE}{path}</loc></url>\n" for path in paths)
    return f'<?xml version="1.0" encoding="utf-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n'


def feed(incidents):
    # Atom needs full timestamps; a month-only date becomes the first of the month.
    def stamp(i):
        day = last_changed(i)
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
    guide = load_guide()
    check_guide(guide, incidents)
    if "--check" in sys.argv:
        print(f"{len(incidents)} incidents ok")
        return
    shutil.rmtree(OUT, ignore_errors=True)
    (OUT / "logos").mkdir(parents=True)
    for name in {i["logo"] for i in incidents if i["logo"]}:
        shutil.copyfile(ROOT / "logos" / name, OUT / "logos" / name)
    shutil.copytree(ROOT / "images", OUT / "images")
    shutil.copy(ROOT / "style.css", OUT / "style.css")
    write("index.html", index_page(incidents))
    write("about/index.html", about_page())
    for number, item in enumerate(guide):
        write(item["url"].strip("/") + "/index.html", guide_page(guide, number))
    write("404.html", page("Not found | cyber-incidents", "Page not found.", "/404.html", '<h1>Not found</h1>\n<p><a href="/">All incidents</a></p>'))
    for name in {i["type"] for i in incidents}:
        write(f"type/{name}/index.html", type_page(name, [i for i in incidents if i["type"] == name]))
    for incident in incidents:
        write(f'incidents/{incident["slug"]}/index.html', incident_page(incident))
    write("incidents.json", json.dumps(incidents, indent=2, ensure_ascii=False) + "\n")
    write("feed.xml", feed(incidents))
    write("sitemap.xml", sitemap(incidents, guide))
    write("robots.txt", f"User-agent: *\nAllow: /\nSitemap: {SITE}/sitemap.xml\n")
    print(f"built {len(incidents)} incidents in {OUT}")


if __name__ == "__main__":
    main()
