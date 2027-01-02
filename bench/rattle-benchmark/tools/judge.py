"""Differential judge: replays the corpus against a reference server (A, the
original Python httpbin) and a candidate (B, e.g. httpbin_mh), and compares
the responses.

Like Anthropic's shadowing, each difference is recorded only by its shape and
grouped by fingerprint (family, part, key, kind): one bug tends to leave the
same fingerprint on every request it touches.

What counts as "the same" (decided up front, before the port, and never
loosened to make the candidate pass):
- status code: exact;
- headers: case-insensitive names, values exact, order ignored (HTTP does not
  give header order meaning); Date, Server, Connection, Keep-Alive,
  Transfer-Encoding and Content-Length are framing/identity and are skipped
  (body length is compared instead);
- body: exact bytes after undoing Content-Encoding (two compressors may emit
  different bytes for the same content). A JSON body that is equal as data but
  not byte for byte counts as a difference of kind "json-bytes";
- values that are random by design are checked by format, not value: /uuid,
  /cache's ETag and Last-Modified, the digest nonce and opaque, and the bytes
  of /bytes and /stream-bytes without a seed (length only).

Usage:
  python3 bench/rattle-benchmark/tools/judge.py \\
    --a http://127.0.0.1:18081 --b http://127.0.0.1:18082 --label httpbin_mh
  python3 bench/rattle-benchmark/tools/judge.py \\
    --a http://127.0.0.1:18081 --b http://127.0.0.1:18082 --label httpbin_mh-holdout \\
    --corpus bench/rattle-benchmark/corpus-holdout.jsonl
Appends one summary line to results/judge-runs.jsonl and writes the full
report to results/judge/<label>.json.
"""

import argparse
import base64
import datetime
import gzip
import hashlib
import http.client
import json
import re
import sys
import time
import zlib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

try:
    import brotli
except ImportError:
    brotli = None

try:
    from compression import zstd as _zstd  # Python 3.14
except ImportError:
    try:
        from backports import zstd as _zstd
    except ImportError:
        _zstd = None

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus.jsonl"
RUNS = ROOT / "results" / "judge-runs.jsonl"
REPORTS = ROOT / "results" / "judge"

SKIP_HEADERS = {"date", "server", "connection", "keep-alive", "transfer-encoding", "content-length"}
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
HEX_RE = re.compile(r'"?[0-9a-f]{32,128}"?')
HTTP_DATE_RE = re.compile(r"[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT")


class _RawHTTPResponse(http.client.HTTPResponse):
    """Return single-response 100 Continue replies (e.g. /status/100) directly
    instead of looping until RemoteDisconnected."""

    def begin(self):
        if self.headers is not None:
            return
        peek = self.fp.peek(16)
        if peek.startswith((b"HTTP/1.1 100 ", b"HTTP/1.0 100 ")):
            version, status, reason = self._read_status()
            self.code = self.status = status
            self.reason = reason.strip()
            self.version = 10 if version in ("HTTP/1.0", "HTTP/0.9") else 11
            self.headers = self.msg = http.client.parse_headers(self.fp)
            self.chunked = False
            self.length = 0
            self.will_close = True
            return
        super().begin()


class _RawHTTPConnection(http.client.HTTPConnection):
    response_class = _RawHTTPResponse


def send(base, item, timeout=20):
    u = urlparse(base)
    conn = _RawHTTPConnection(u.hostname, u.port, timeout=timeout)
    body = base64.b64decode(item["body"])
    try:
        conn.putrequest(item["method"], item["path"], skip_host=True, skip_accept_encoding=True)
        for k, v in item["headers"]:
            conn.putheader(k, v)
        conn.endheaders(body if body else None)
        r = conn.getresponse()
        data = r.read() if item["method"] != "HEAD" else b""
        return {"status": r.status, "headers": r.getheaders(), "body": data}
    except Exception as e:  # a crash or hang is a difference too
        return {"status": -1, "headers": [], "body": repr(e).encode(), "error": type(e).__name__}
    finally:
        conn.close()


def decode_body(resp):
    enc = ",".join(v for k, v in resp["headers"] if k.lower() == "content-encoding").strip().lower()
    body = resp["body"]
    try:
        if enc == "gzip":
            return gzip.decompress(body)
        if enc == "deflate":
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -15)
        if enc == "br":
            if brotli is None:
                raise RuntimeError("brotli package not installed")
            return brotli.decompress(body)
        if enc == "zstd":
            if _zstd is None:
                raise RuntimeError("zstd package not installed")
            return _zstd.decompress(body)
    except Exception:
        return b"<undecodable " + enc.encode() + b">" + body
    return body


def random_by_design(item):
    p = item["path"]
    if item["family"] in ("bytes", "stream-bytes") and "seed=" not in p:
        return "length"
    return None


def normalize_header(item, name, value):
    if name == "www-authenticate" and value.lower().startswith("digest"):
        value = re.sub(r'nonce="[0-9a-f]+"', 'nonce="<hex>"', value)
        value = re.sub(r'opaque="[0-9a-f]+"', 'opaque="<hex>"', value)
    if item["family"] == "cache" and name == "etag" and HEX_RE.fullmatch(value):
        value = "<etag>"
    if name in ("last-modified", "expires") and HTTP_DATE_RE.fullmatch(value):
        value = "<http-date>"
    if name == "allow":
        # Werkzeug builds Allow from a set: its order changes from one process
        # to the next (seen in calibration), so compare it as a set.
        value = ", ".join(sorted(m.strip() for m in value.split(",")))
    return value


def normalize_body(item, body):
    if item["family"] == "uuid":
        return UUID_RE.sub("<uuid>", body.decode("utf-8", "replace")).encode()
    return body


def header_multiset(item, headers):
    out = Counter()
    for k, v in headers:
        name = k.lower()
        if name in SKIP_HEADERS:
            continue
        out[(name, normalize_header(item, name, v))] += 1
    return out


def first_json_diff(a, b, path="$"):
    if type(a) is not type(b):
        return path, "type"
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                return f"{path}.{k}", "extra-key"
            if k not in b:
                return f"{path}.{k}", "missing-key"
            d = first_json_diff(a[k], b[k], f"{path}.{k}")
            if d:
                return d
        return None
    if isinstance(a, list):
        if len(a) != len(b):
            return path, "list-length"
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_json_diff(x, y, f"{path}[]")
            if d:
                return d
        return None
    return (path, "value") if a != b else None


def compare(item, ra, rb):
    """Returns a list of differences: dicts with fingerprint fields plus shape."""
    diffs = []
    fam = item["family"]
    if ra.get("error") or rb.get("error"):
        err_a = ra.get("error")
        err_b = rb.get("error")
        if err_a and err_b:
            return [{"family": fam, "part": "transport", "key": err_b,
                     "kind": f"both-error:{err_a}"}]
        return [{"family": fam, "part": "transport", "key": err_b or "none",
                 "kind": "error" if err_b else f"reference-{err_a}"}]
    if ra["status"] != rb["status"]:
        diffs.append({"family": fam, "part": "status", "key": str(ra["status"]), "kind": f"got-{rb['status']}"})
    ha, hb = header_multiset(item, ra["headers"]), header_multiset(item, rb["headers"])
    if ha != hb:
        names = {n for n, _ in ha} | {n for n, _ in hb}
        for n in sorted(names):
            va = sorted(v for (k, v), c in ha.items() if k == n for _ in range(c))
            vb = sorted(v for (k, v), c in hb.items() if k == n for _ in range(c))
            if va != vb:
                kind = "missing" if not vb else "extra" if not va else "value"
                diffs.append({"family": fam, "part": "header", "key": n, "kind": kind})
    ba, bb = decode_body(ra), decode_body(rb)
    mode = random_by_design(item)
    if mode == "length":
        if len(ba) != len(bb):
            diffs.append({"family": fam, "part": "body", "key": "$", "kind": "length"})
        return diffs
    ba, bb = normalize_body(item, ba), normalize_body(item, bb)
    if ba != bb:
        try:
            ja, jb = json.loads(ba), json.loads(bb)
            d = first_json_diff(ja, jb)
            if d:
                diffs.append({"family": fam, "part": "body", "key": d[0], "kind": d[1]})
            else:
                diffs.append({"family": fam, "part": "body", "key": "$", "kind": "json-bytes"})
        except (ValueError, UnicodeDecodeError):
            pos = next((i for i, (x, y) in enumerate(zip(ba, bb)) if x != y), min(len(ba), len(bb)))
            diffs.append({"family": fam, "part": "body", "key": "$", "kind": "bytes",
                          "first_diff": pos, "len_a": len(ba), "len_b": len(bb)})
    return diffs


def _endpoint_key(url):
    u = urlparse(url.strip())
    scheme = (u.scheme or "http").lower()
    host = (u.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        host = "127.0.0.1"
    port = u.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True, help="reference (original Python)")
    ap.add_argument("--b", required=True, help="candidate (e.g. httpbin_mh)")
    ap.add_argument("--label", default="httpbin_mh")
    ap.add_argument("--note", default="")
    ap.add_argument("--corpus", default=str(CORPUS))
    ap.add_argument("--no-log", action="store_true", help="do not write report or append to judge-runs.jsonl")
    args = ap.parse_args()

    if _endpoint_key(args.a) == _endpoint_key(args.b):
        raise SystemExit(f"error: --a ({args.a}) and --b ({args.b}) resolve to the same server; refusing self-diff")

    corpus = [json.loads(line) for line in Path(args.corpus).read_text().splitlines() if line.strip()]
    if not corpus:
        raise SystemExit(f"error: corpus {args.corpus} contains zero requests")
    t0 = time.time()

    def run(item):
        return item, send(args.a, item), send(args.b, item)

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(run, corpus))

    per_request = []
    prints = defaultdict(list)
    for item, ra, rb in results:
        diffs = compare(item, ra, rb)
        per_request.append({"id": item["id"], "family": item["family"], "ok": not diffs})
        for d in diffs:
            fp = "|".join([d["family"], d["part"], d["key"], d["kind"]])
            prints[fp].append({"id": item["id"], "method": item["method"], "path": item["path"],
                               **{k: v for k, v in d.items() if k in ("first_diff", "len_a", "len_b")}})

    matched = sum(r["ok"] for r in per_request)
    fam_total, fam_ok = Counter(), Counter()
    for r in per_request:
        fam_total[r["family"]] += 1
        fam_ok[r["family"]] += r["ok"]
    summary = {
        "label": args.label,
        "note": args.note,
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "corpus": Path(args.corpus).name,
        "corpus_sha256": hashlib.sha256(Path(args.corpus).read_bytes()).hexdigest()[:16],
        "judge_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16],
        "requests": len(corpus),
        "matched": matched,
        "match_rate": round(matched / len(corpus), 4),
        "fingerprints": len(prints),
        "families_fully_matched": sum(fam_ok[f] == fam_total[f] for f in fam_total),
        "families": len(fam_total),
        "judge_seconds": round(time.time() - t0, 2),
    }
    report = {
        "summary": summary,
        "fingerprints": {fp: {"count": len(v), "examples": v[:3]} for fp, v in
                         sorted(prints.items(), key=lambda kv: -len(kv[1]))},
        "families": {f: {"ok": fam_ok[f], "total": fam_total[f]} for f in sorted(fam_total)},
    }
    if not args.no_log:
        REPORTS.mkdir(parents=True, exist_ok=True)
        (REPORTS / f"{args.label}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
        RUNS.parent.mkdir(parents=True, exist_ok=True)
        with RUNS.open("a") as f:
            f.write(json.dumps(summary, ensure_ascii=False) + "\n")
    print(json.dumps(summary, ensure_ascii=False))
    for fp, v in list(report["fingerprints"].items())[:25]:
        print(f"  {v['count']:4d}  {fp}")
    if matched != len(corpus) or prints:
        sys.exit(1)


if __name__ == "__main__":
    main()
