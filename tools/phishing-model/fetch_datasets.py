#!/usr/bin/env python3
"""Download the phishing-model training data into a local folder (never the repo).

Standard library only. Re-runnable: each source is skipped when its output
file already exists (delete it to refresh).

Sources (see tools/phishing-model/README.md for terms of use):
  phishtank.csv   PhishTank "online-valid" verified phishing URLs (positives)
  openphish.txt   OpenPhish community feed (positives; used as an external
                  hold-out set, never for training)
  top-1m.csv      Tranco top-1M domain list (decides which crawled domains
                  count as benign)
  benign_cc.txt   Real crawled page URLs (HTTP 200 HTML) from the Common
                  Crawl CDX index: one index block (found via cluster.idx)
                  for each of a seeded random sample of Tranco-listed
                  domains, keeping only Tranco-listed domains' URLs. Benign data with real paths
                  and queries matters: homepage-only benign data teaches a
                  model that "has a path" means phishing.

Usage:  python fetch_datasets.py <data_dir> [--domains N] [--per-domain K] [--crawl CC-MAIN-...]
"""
import argparse
import io
import json
import os
import random
import sys
import time
import urllib.parse
import urllib.request
import zipfile
import zlib

UA = "Aegis-DLP-phishing-model-trainer/1 (research)"
PHISHTANK = "https://data.phishtank.com/data/online-valid.csv"
OPENPHISH = "https://openphish.com/feed.txt"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
GZIP_MAGIC = bytes([0x1F, 0x8B, 0x08])
NEWLINE = chr(10)


def get(url, timeout=120, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_file(path, url, transform=None):
    if os.path.exists(path):
        print(f"skip {os.path.basename(path)} (exists)")
        return
    data = get(url, timeout=600)
    if transform:
        data = transform(data)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    print(f"wrote {os.path.basename(path)} ({len(data)} bytes)")


def unzip_first(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return z.read(z.namelist()[0])


def read_gzip_members(data):
    """Decompress concatenated gzip members from `data`, starting at the first
    gzip header. CDX shards are made of independent ~3000-line members, so a
    byte range read from anywhere decodes from the next member on."""
    out = []
    pos = data.find(GZIP_MAGIC)
    while 0 <= pos < len(data):
        d = zlib.decompressobj(31)
        try:
            chunk = d.decompress(data[pos:])
        except zlib.error:
            pos = data.find(GZIP_MAGIC, pos + 1)  # false header match -- resync
            continue
        if not d.eof:
            break  # member cut off by the end of the range
        out.append(chunk)
        pos = len(data) - len(d.unused_data)
    return b"".join(out).decode("utf-8", "replace").splitlines()


def surt_domain(surt_key):
    """'com,example,www)/path' -> registrable-ish 'example.com'."""
    host = surt_key.split(")", 1)[0].split(":", 1)[0]
    labels = list(reversed(host.split(",")))
    return registrable(".".join(labels))


def cc_sample(crawl, data_dir, domains_wanted, tranco, seed):
    """Real crawled HTML page URLs (status 200) for many Tranco-listed
    domains: cluster.idx lists every gzip block of the CDX index with its
    first key and byte range, so one small ranged read per chosen domain
    returns that domain's crawled URLs."""
    base = f"https://data.commoncrawl.org/cc-index/collections/{crawl}/indexes"
    idx_path = os.path.join(data_dir, f"cluster-{crawl}.idx")
    if not os.path.exists(idx_path):
        tmp = idx_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(get(f"{base}/cluster.idx", timeout=1800))
        os.replace(tmp, idx_path)
    blocks = {}  # domain -> list of (shard, offset, length)
    with open(idx_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip(NEWLINE).split(chr(9))
            if len(parts) < 4:
                continue
            dom = surt_domain(parts[0].split(" ", 1)[0])
            if dom in tranco:
                blocks.setdefault(dom, []).append((parts[1], int(parts[2]), int(parts[3])))
    rng = random.Random(seed)
    chosen = sorted(blocks)
    rng.shuffle(chosen)
    chosen = chosen[:domains_wanted]
    print(f"cluster.idx: {len(blocks)} Tranco-listed domains have blocks; fetching one block for {len(chosen)}")
    urls = []
    for i, dom in enumerate(chosen):
        shard, offset, length = rng.choice(blocks[dom])
        data = None
        for attempt in range(3):
            try:
                data = get(f"{base}/{shard}", headers={"Range": f"bytes={offset}-{offset + length - 1}"})
                break
            except Exception:
                time.sleep(3 * (attempt + 1))
        if data is None:
            continue
        for line in read_gzip_members(data):
            parts = line.split(" ", 2)
            if len(parts) < 3:
                continue
            try:
                rec = json.loads(parts[2])
            except ValueError:
                continue
            if rec.get("status") == "200" and rec.get("mime") == "text/html" and "url" in rec:
                urls.append(rec["url"])
        if (i + 1) % 100 == 0:
            print(f"  {i + 1}/{len(chosen)} blocks, {len(urls)} candidate urls", flush=True)
    return urls


def registrable(host):
    """Same simplification the agent uses for country second-level suffixes."""
    labels = host.lower().strip(".").split(".")
    if len(labels) > 2 and len(labels[-2]) <= 3 and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data_dir")
    ap.add_argument("--crawl", default="CC-MAIN-2026-39")
    ap.add_argument("--domains", type=int, default=1200)
    ap.add_argument("--per-domain", type=int, default=15)
    ap.add_argument("--seed", type=int, default=20261005)
    a = ap.parse_args()
    os.makedirs(a.data_dir, exist_ok=True)

    def p(name):
        return os.path.join(a.data_dir, name)

    fetch_file(p("phishtank.csv"), PHISHTANK)
    fetch_file(p("openphish.txt"), OPENPHISH)
    fetch_file(p("top-1m.csv"), TRANCO, unzip_first)

    out = p("benign_cc.txt")
    if os.path.exists(out):
        print("skip benign_cc.txt (exists)")
        return 0
    with open(p("top-1m.csv"), encoding="utf-8") as f:
        tranco = {line.strip().split(",", 1)[1] for line in f if "," in line}
    candidates = cc_sample(a.crawl, a.data_dir, a.domains, tranco, a.seed)
    rng = random.Random(a.seed)
    rng.shuffle(candidates)
    per_domain, kept = {}, []
    for u in candidates:
        try:
            host = urllib.parse.urlsplit(u).hostname or ""
        except ValueError:
            continue
        reg = registrable(host)
        if reg not in tranco:  # only domains on the Tranco top-1M list count as benign
            continue
        if per_domain.get(reg, 0) >= a.per_domain:
            continue
        per_domain[reg] = per_domain.get(reg, 0) + 1
        kept.append(u)
    kept.sort()
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.writelines(u + NEWLINE for u in kept)
    os.replace(tmp, out)
    print(f"wrote benign_cc.txt ({len(kept)} urls from {len(per_domain)} Tranco-listed domains)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
