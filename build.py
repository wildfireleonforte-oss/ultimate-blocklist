#!/usr/bin/env python3
"""Builds Ultimate_Blocklist.txt. Aborts without writing anything if a source or a check fails."""
import datetime
import io
import pathlib
import re
import sys
import time
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / "Ultimate_Blocklist.txt"
README = ROOT / "README.md"

HAGEZI = [
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/{}-onlydomains.txt",
    "https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/wildcard/{}-onlydomains.txt",
]


def hagezi(name):
    return [u.format(name) for u in HAGEZI]


# name: (urls tried in order, minimum number of domains expected)
# CURATED lists are designed to block whole domains including subdomains.
CURATED = {
    "hagezi_ultimate": (hagezi("ultimate"), 150000),
    "hagezi_tif": (hagezi("tif"), 300000),
    "hagezi_fake": (hagezi("fake"), 3000),
    "hagezi_popupads": (hagezi("popupads"), 20000),
    "oisd_big": (["https://big.oisd.nl/domainswild2"], 80000),
    "adguard_dns": (["https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"], 60000),
    "1hosts_lite": (["https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/adblock.txt"], 40000),
}
# OTHER lists name single hosts, so public suffixes and very popular domains are filtered out.
OTHER = {
    "stevenblack": (["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"], 30000),
    "phishing_army": (["https://phishing.army/download/phishing_army_blocklist.txt"], 40000),
    "phishing_database": (["https://phish.co.za/latest/phishing-domains-ACTIVE.txt"], 100000),
    "urlhaus": (["https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh.txt"], 500),
    "dandelion_malware": (["https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt"], 4000),
    "nocoin": (["https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt"], 100),
}
# Only used to leave out entries that StevenBlack took from this list (license).
PETERLOWE = (["https://pgl.yoyo.org/adservers/serverlist.php?hostformat=nohtml&showintro=0&mimetype=plaintext"], 1000)

MUST_WORK = """google.com www.google.com youtube.com microsoft.com login.microsoftonline.com
windowsupdate.com github.com raw.githubusercontent.com github.io apple.com icloud.com whatsapp.net
paypal.com amazon.de amazon.com sparkasse.de wikipedia.org netflix.com spotify.com discord.com
docs.google.com drive.google.com cloudflare.com amazonaws.com""".split()
MUST_BLOCK = ["doubleclick.net", "google-analytics.com", "ads.tiktok.com"]

DOMAIN = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})")
ADBLOCK = re.compile(r"(@@)?\|\|([^\^/$*]+)\^\|?")


def fetch(urls):
    error = None
    for attempt in range(3):
        for url in urls:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (blocklist build)"})
                with urllib.request.urlopen(req, timeout=120) as resp:
                    return resp.read()
            except Exception as exc:
                error = exc
                print(f"  {url}: {exc}", flush=True)
        time.sleep(15 * (attempt + 1))
    sys.exit(f"ABORT: source not reachable: {urls[0]} ({error})")


def parse(data):
    block, allow = set(), set()
    for raw in data.decode("utf-8", "replace").splitlines():
        t = raw.strip()
        if not t or t[0] in "!#[":
            continue
        is_allow = False
        m = ADBLOCK.fullmatch(t)
        if m:
            is_allow, t = bool(m.group(1)), m.group(2)
        else:
            parts = t.split("#", 1)[0].split()
            if len(parts) == 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
                t = parts[1]
            elif len(parts) == 1:
                t = parts[0]
            else:
                continue
        t = t.lower().rstrip(".")
        if t.startswith("*."):
            t = t[2:]
        if not t.isascii():
            try:
                t = t.encode("idna").decode("ascii")
            except UnicodeError:
                continue
        if DOMAIN.fullmatch(t) and not t.endswith((".local", ".localdomain")):
            (allow if is_allow else block).add(t)
    return block, allow


def load(name, spec):
    urls, minimum = spec
    block, allow = parse(fetch(urls))
    print(f"{name:20} {len(block):>8}", flush=True)
    if len(block) < minimum:
        sys.exit(f"ABORT: {name} has only {len(block)} domains, expected at least {minimum}")
    return block, allow


def parents(d):
    i = d.find(".")
    while i >= 0:
        d = d[i + 1:]
        if "." not in d:
            return
        yield d
        i = d.find(".")


def covered(d, s):
    return d in s or any(p in s for p in parents(d))


def main():
    curated, not_adguard, allow = set(), set(), set()
    for name, spec in CURATED.items():
        block, exceptions = load(name, spec)
        curated |= block
        allow |= exceptions
        if name != "adguard_dns":
            not_adguard |= block

    others = {name: load(name, spec)[0] for name, spec in OTHER.items()}
    others["stevenblack"] -= load("(peterlowe)", PETERLOWE)[0]
    other = set().union(*others.values())

    protected = set()
    for line in fetch(["https://publicsuffix.org/list/public_suffix_list.dat"]).decode("utf-8").splitlines():
        t = line.strip()
        if t and not t.startswith(("//", "!")):
            t = t[2:] if t.startswith("*.") else t
            protected.add(t)
    if len(protected) < 5000:
        sys.exit("ABORT: public suffix list looks incomplete")
    with zipfile.ZipFile(io.BytesIO(fetch(["https://tranco-list.eu/top-1m.csv.zip"]))) as z:
        with z.open(z.namelist()[0]) as f:
            top = [next(f).decode().strip().split(",")[1] for _ in range(10000)]
    protected.update(top)

    false_positives = {
        t for t in (l.split("#", 1)[0].strip().lower() for l in (ROOT / "allowlist.txt").read_text("utf-8").splitlines()) if t
    }

    kept_other = {d for d in other if d in curated or d not in protected}
    domains = (curated | kept_other) - false_positives
    not_adguard = (not_adguard | kept_other) - false_positives

    final = sorted(d for d in domains if not any(p in domains for p in parents(d)))
    exceptions = sorted(e for e in allow if covered(e, domains) and not covered(e, not_adguard))

    # Safety checks: on failure the published list stays as it is.
    broken = [d for d in MUST_WORK if covered(d, domains)]
    if broken:
        sys.exit(f"ABORT: important domains would be blocked: {broken}")
    missing = [d for d in MUST_BLOCK if not covered(d, domains)]
    if missing:
        sys.exit(f"ABORT: expected domains are not blocked: {missing}")
    old = 0
    header = []
    if OUT.exists():
        with OUT.open(encoding="utf-8") as f:
            for line in f:
                if not line.startswith("!"):
                    break
                header.append(line.rstrip("\n"))
                if line.startswith("! Number of entries:"):
                    old = int(line.split(":")[1])
    if not header:
        sys.exit("ABORT: existing list header not found")
    if not 0.6 * old <= len(final) <= 1.7 * old:
        sys.exit(f"ABORT: number of entries jumped from {old} to {len(final)}")

    now = datetime.datetime.now(datetime.timezone.utc)
    lines = []
    for h in header:
        if h.startswith(("! Created:", "! Last updated:")):
            h = f"! Last updated: {now:%Y-%m-%d %H:%M} UTC"
        elif h.startswith("! Number of entries:"):
            h = f"! Number of entries: {len(final)}"
        lines.append(h)
    lines += [f"@@||{e}^" for e in exceptions]
    lines += [f"||{d}^" for d in final]
    text = "\n".join(lines) + "\n"
    if len(text) > 95_000_000:
        sys.exit("ABORT: file would exceed GitHub's 100 MB limit")
    OUT.write_text(text, encoding="utf-8", newline="\n")

    count = f"{len(final):,}".replace(",", ".")
    readme = README.read_text("utf-8")
    readme = re.sub(r"(\*\*Einträge:\*\* )[\d.]+", rf"\g<1>{count}", readme)
    readme = re.sub(r"(\*\*Stand:\*\* )[\d.]+", rf"\g<1>{now:%d.%m.%Y}", readme)
    README.write_text(readme, encoding="utf-8", newline="\n")
    print(f"OK: {old} -> {len(final)} domains, {len(exceptions)} exceptions")


if __name__ == "__main__":
    main()
