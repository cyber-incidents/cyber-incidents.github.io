# Adding an incident

Each incident is one TOML file in `incidents/`, named `YYYY-MM-company-name.toml` after the date it happened. Add a word or two if the company has several (`2026-05-tanstack-npm.toml`).

```toml
title = "Short description of what happened"   # no company name, sentence case, under 80 characters
company = "Example"
domain = "example.com"        # also picks the logo
date = "2026-05-11"           # when it happened (or first became known); "2026-05" if the day is not public
disclosed = "2026-05-12"      # optional: when it became public
type = "supply-chain"
status = "confirmed"          # confirmed, claimed or disputed; see below
cves = ["CVE-2026-12345"]     # optional

summary = """
Two to five plain sentences: what happened, to whom, how it was found.
"""

# The next three are optional. Leave them out if the sources do not say.
impact = """What was exposed, stolen or broken, with numbers."""
cause = """How the attackers got in."""
ai = """How AI was involved, as stated by a source. Leave out if it was not."""

# What people can do to avoid this or limit the damage. Concrete and specific to this incident.
lessons = [
  "Install dependencies in CI with lifecycle scripts turned off.",
]

[[techniques]]                # what the attackers did, in order, one block per step
name = "Cache poisoning"
attack = "T1195.002"          # optional: MITRE ATT&CK id, only if it clearly fits
detail = "How it worked in this incident, in one to three sentences."

[[timeline]]                  # the incident itself, through to containment
date = "2026-05-11"
event = "Malicious versions published"

[[updates]]                   # later developments: new findings, revised numbers, arrests, fines
date = "2026-06-02"
event = "The company raised the number of affected customers to 1,200"

[[sources]]                   # at least one; put the company's own statement first
kind = "official"
title = "Title of the page"
url = "https://example.com/blog/postmortem"
publisher = "Example"         # optional; for tweets, the @handle
date = "2026-05-12"           # optional
```

- `type`: supply-chain, data-breach, ransomware, credential-theft, extortion, vulnerability, misconfiguration, account-takeover, crypto-theft, espionage, insider, other
- `status`: confirmed (the company, project or an authority acknowledged the incident), claimed (nobody responsible has), disputed (the company denies it)
- source `kind`: official, advisory, research, news, tweet, discussion

## Techniques and lessons

This is the part people use to protect themselves, so take the most care here. Describe techniques well enough that a defender can recognise and block them. Do not include working exploit code, payloads or step-by-step attack instructions. Lessons should follow from what went wrong, and prefer fixes the company or researchers recommended. Skip generic advice such as "use strong passwords".

## Rules

- Public information only, and every fact must be in one of the listed sources. Lessons may be your own reasoning from those facts.
- Say who claims what. "The group says it took 2 TB" is not "2 TB was stolen".
- Use your own words. Do not paste from articles.
- Do not link to stolen data, leak sites or live malware.
- Do not name private individuals.

## Logo

Put a small square logo at `logos/<domain>.png` (PNG only, about 128 px, under 100 KB). Without one the page shows the first letter. If the project has no domain of its own, name the file after the project and add `logo = "project-name"` to the entry, so it does not show someone else's logo.

## Check your entry

```
python build.py --check
python build.py && python -m http.server -d _site
```

Needs Python 3.11 or later and nothing else.

## License

By contributing you agree that entries and text are published under CC BY 4.0 and code under the MIT license.
