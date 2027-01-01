#!/usr/bin/env python3
"""Check domains against the NRD Lookup Table. No DNS setup needed.

    python3 nrd_check.py example.com shop.example.co.uk
    python3 nrd_check.py -f domains.txt          # one name per line, prints the new ones
    python3 nrd_check.py --days 7 example.com    # 7, 30 (default) or 60 day window

The filter file is downloaded once and reused until a new one is published.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.request
from http.client import HTTPException

BASE = "https://domainkits.com/nrd-lookup-table"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localdomain", ".test", ".example",
                  ".invalid", ".localhost", ".corp", ".intranet", ".private", ".docker", ".arpa")
M = 0xFFFFFFFFFFFFFFFF


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "nrd-check/1.0"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def save(path, data):
    with open(path + ".tmp", "wb") as f:
        f.write(data)
    os.replace(path + ".tmp", path)


def filter_file(days):
    """Return the path of the current filter, downloading it when a new one is out.

    When a download fails, for example because the daily limit is reached, the local file is used.
    """
    path = "NRDS-%dd.bin" % days
    local = os.path.exists(path)
    try:
        info = json.loads(fetch("%s/NRDS-%dd.json" % (BASE, days)))
        if local:
            with open(path, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() == info["sha256"]:
                    return path
        print("downloading %s (%.0f MB)" % (path, info["bytes"] / 1048576), file=sys.stderr)
        data = fetch("%s/%s" % (BASE, path))
        if hashlib.sha256(data).hexdigest() != info["sha256"]:
            raise ValueError("checksum does not match")
    except (OSError, HTTPException, ValueError) as e:
        if not local:
            sys.exit("could not download %s (%s), try again later" % (path, e))
        print("using the local %s (%s)" % (path, e), file=sys.stderr)
        return path
    save(path, data)
    return path


def rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & M


def siphash(data):
    """SipHash-2-4 with an all-zero key."""
    v0, v1, v2, v3 = 0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573

    def rounds(n):
        nonlocal v0, v1, v2, v3
        for _ in range(n):
            v0 = (v0 + v1) & M
            v1 = rotl(v1, 13) ^ v0
            v0 = rotl(v0, 32)
            v2 = (v2 + v3) & M
            v3 = rotl(v3, 16) ^ v2
            v0 = (v0 + v3) & M
            v3 = rotl(v3, 21) ^ v0
            v2 = (v2 + v1) & M
            v1 = rotl(v1, 17) ^ v2
            v2 = rotl(v2, 32)

    full = len(data) // 8 * 8
    words = [int.from_bytes(data[i:i + 8], "little") for i in range(0, full, 8)]
    words.append(int.from_bytes(data[full:], "little") | (len(data) & 0xFF) << 56)
    for w in words:
        v3 ^= w
        rounds(2)
        v0 ^= w
    v2 ^= 0xFF
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


class Filter:
    """The two tables in a filter file: fingerprints, then one correction bit per cell."""

    def __init__(self, path):
        with open(path, "rb") as f:
            head = f.readline()
            self.body = f.read()
        self.head = json.loads(head)
        self.l1, self.l2 = self.head["layer1"], self.head["layer2"]
        if len(self.body) != self.l1["cells"] + (self.l2["cells"] + 7) // 8:
            sys.exit("%s is incomplete, delete it and run again" % path)

    @staticmethod
    def cells(layer, h):
        seg = layer["seg"]
        first = (h >> 32) * layer["nseg"] >> 32
        mix = h * 0x9E3779B97F4A7C15 & M
        return [(first + i) * seg + (mix >> 22 * i & (seg - 1)) for i in range(3)]

    def __contains__(self, domain):
        h = siphash(domain.encode())
        a, b, c = self.cells(self.l1, h)
        if self.body[a] ^ self.body[b] ^ self.body[c] != ((h ^ h >> 29) * 0xBF58476D1CE4E5B9 & M) >> 56:
            return False
        odd, base = 0, self.l1["cells"]
        for x in self.cells(self.l2, (h ^ h >> 31) * 0x94D049BB133111EB & M):
            odd ^= self.body[base + x // 8] >> (x % 8)
        return bool(odd & 1)


def suffix_rules():
    """ICANN rules of the public suffix list, used to cut host names down to the registered domain."""
    path = "public_suffix_list.dat"
    if not os.path.exists(path):
        save(path, fetch(PSL_URL))
    rules = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            if "===END ICANN DOMAINS===" in line:
                break
            line = line.strip()
            if line and not line.startswith("//"):
                mark = line[0] if line[0] == "!" else ""
                name = line[len(mark):]
                wild = "*." if name.startswith("*.") else ""
                rules.add(mark + wild + name[len(wild):].encode("idna").decode())
    return rules


def registered_domain(name, rules):
    """example.co.uk for www.example.co.uk, or "" for local names, IP addresses and bare suffixes."""
    host = name.strip().lower().rstrip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode()
        except UnicodeError:
            return ""
    if "." not in host or host.endswith(LOCAL_SUFFIXES):
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    labels = host.split(".")
    size = 1
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if "!" + cand in rules:
            continue
        if cand in rules or "*." + ".".join(labels[i + 1:]) in rules:
            size = len(labels) - i
            break
    return ".".join(labels[-size - 1:]) if len(labels) > size else ""


def main():
    p = argparse.ArgumentParser(description="Check domains against the NRD Lookup Table.")
    p.add_argument("domains", nargs="*", help="domain or host names")
    p.add_argument("-f", "--file", help="file with one name per line, - for standard input")
    p.add_argument("--days", type=int, choices=(7, 30, 60), default=30, help="registration window")
    p.add_argument("--filter", help="use this filter file and download nothing")
    args = p.parse_args()

    names = list(args.domains)
    if args.file:
        with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="replace")) as f:
            names += [line.split()[0] for line in f if line.strip() and not line.startswith("#")]
    if not names:
        p.error("give a domain, or a file with -f")

    flt = Filter(args.filter or filter_file(args.days))
    h = flt.head
    print("filter: %d days, built %s, %s domains" % (h["window_days"], h["built"], format(h["new"], ",")))
    hosts = [n.strip().lower().rstrip(".") for n in names]
    rules = suffix_rules() if any(n.count(".") > 1 for n in hosts) else set()

    new, start = 0, time.perf_counter()
    for name in hosts:
        domain = registered_domain(name, rules)
        hit = bool(domain) and domain in flt
        new += hit
        if hit or not args.file:
            note = "" if domain in (name, "") else "  (%s)" % domain
            print("%-4s %s%s" % ("NEW" if hit else "-", name, note))
    took = time.perf_counter() - start
    print("%s checked, %s newly registered, %.2f s" % (format(len(hosts), ","), format(new, ","), took))


if __name__ == "__main__":
    main()
