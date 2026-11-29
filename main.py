#!/usr/bin/env python3
# NPSN-INTEL OMEGA X — public-source institutional intelligence
from __future__ import annotations
import argparse, csv, hashlib, html, json, os, re, socket, sys, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlunparse, quote_plus
import requests
from bs4 import BeautifulSoup

APP = "NPSN-INTEL OMEGA X"
OUT = Path("output")
CACHE = Path(".cache")
UA = "Mozilla/5.0 (compatible; NPSN-Intel-Research/1.0; +public-source-research)"
TIMEOUT = 18
MAX_RESULTS_PER_QUERY = 12
SENSITIVE_HINTS = re.compile(r"(NIK|NISN|KK|Kartu Keluarga|alamat rumah|nomor telepon|tanggal lahir|data siswa|data orang tua|password|kata sandi)", re.I)

@dataclass
class Finding:
    query: str
    title: str
    url: str
    domain: str
    snippet: str
    source_engine: str
    exposure_signal: bool = False

def canonical_url(raw: str) -> str:
    try:
        p = urlparse(raw)
        if p.scheme not in ("http", "https") or not p.netloc: return ""
        host = p.netloc.lower().removeprefix("www.")
        path = re.sub(r"/+", "/", p.path or "/")
        return urlunparse((p.scheme.lower(), host, path.rstrip("/") or "/", "", "", ""))
    except Exception:
        return ""

def make_queries(npsn: str, school: str = "") -> list[str]:
    terms = [f'"{npsn}"']
    if school.strip(): terms.append(f'"{school.strip()}"')
    queries = []
    for term in terms:
        queries += [
            f'{term} sekolah profil identitas alamat',
            f'{term} site:kemendikdasmen.go.id OR site:kemdikbud.go.id',
            f'{term} site:dapo.kemdikbud.go.id OR site:referensi.data.kemdikbud.go.id',
            f'{term} site:ban-pdm.id akreditasi',
            f'{term} kepala sekolah guru tenaga kependidikan',
            f'{term} fasilitas sarana prasarana rombongan belajar',
            f'{term} filetype:pdf',
            f'{term} filetype:xlsx OR filetype:xls OR filetype:csv',
            f'{term} filetype:docx OR filetype:doc OR filetype:pptx',
            f'{term} pengumuman berita prestasi kegiatan',
            f'{term} laporan tahunan profil sekolah',
            f'{term} domain website resmi',
            f'{term} arsip lama perubahan profil',
            f'{term} insiden keamanan paparan data pemberitahuan',
            f'{term} indeks mesin pencari cache dokumen publik',
        ]
    # keep order, remove duplicates
    return list(dict.fromkeys(queries))

def fetch(url: str, params=None):
    r = requests.get(url, params=params, headers={"User-Agent": UA}, timeout=TIMEOUT)
    r.raise_for_status()
    return r.text

def search_ddg(query: str) -> list[Finding]:
    url = "https://html.duckduckgo.com/html/"
    soup = BeautifulSoup(fetch(url, {"q": query}), "html.parser")
    out = []
    for item in soup.select(".result")[:MAX_RESULTS_PER_QUERY]:
        a = item.select_one(".result__a")
        sn = item.select_one(".result__snippet")
        if not a: continue
        raw = a.get("href", "")
        # DDG redirect links often contain uddg=
        if "uddg=" in raw:
            from urllib.parse import parse_qs
            raw = parse_qs(urlparse(raw).query).get("uddg", [raw])[0]
        u = canonical_url(raw)
        if not u: continue
        title = a.get_text(" ", strip=True)
        snippet = sn.get_text(" ", strip=True) if sn else ""
        signal = bool(SENSITIVE_HINTS.search(title + " " + snippet))
        # Do not retain snippets likely to contain personal/sensitive records.
        if signal: snippet = "[Snippet disamarkan: mengandung indikasi informasi sensitif]"
        out.append(Finding(query, title, u, urlparse(u).netloc, snippet, "DuckDuckGo", signal))
    return out

def search_bing_rss(query: str) -> list[Finding]:
    url = "https://www.bing.com/search"
    soup = BeautifulSoup(fetch(url, {"q": query, "format": "rss"}), "xml")
    out = []
    for item in soup.find_all("item")[:MAX_RESULTS_PER_QUERY]:
        link = item.link.get_text(strip=True) if item.link else None
        title = item.title.get_text(" ", strip=True) if item.title else ""
        desc = item.description.get_text(" ", strip=True) if item.description else ""
        u = canonical_url(link or "")
        if not u: continue
        signal = bool(SENSITIVE_HINTS.search(title + " " + desc))
        if signal: desc = "[Snippet disamarkan: mengandung indikasi informasi sensitif]"
        out.append(Finding(query, title, u, urlparse(u).netloc, desc, "Bing RSS", signal))
    return out

def run_search(query: str) -> list[Finding]:
    found = []
    for engine, fn in (("DuckDuckGo", search_ddg), ("Bing RSS", search_bing_rss)):
        try:
            found.extend(fn(query))
        except Exception as e:
            print(f"  [!] {engine}: {type(e).__name__}: {e}")
        time.sleep(0.7)
    return found

def passive_domain_checks(findings: list[Finding], school: str):
    domains = sorted({f.domain for f in findings if f.domain and not any(x in f.domain for x in ("google.", "bing.", "duckduckgo."))})
    return {"domains_seen_in_public_results": domains,
            "note": "Hanya domain yang muncul pada hasil publik. Tidak dilakukan pemindaian port, eksploitasi, login, atau enumerasi agresif."}

def write_reports(npsn: str, school: str, findings: list[Finding], query_count: int):
    OUT.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"npsn-{npsn}-{stamp}"
    unique = {}
    for f in findings:
        unique.setdefault(f.url, f)
    items = list(unique.values())
    exposure = [asdict(x) for x in items if x.exposure_signal]
    report = {
        "tool": APP, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "npsn": npsn, "school_name_input": school,
        "search_queries_executed": query_count, "unique_public_results": len(items),
        "exposure_indicators": exposure,
        "domain_intelligence": passive_domain_checks(items, school),
        "findings": [asdict(x) for x in items],
        "limitations": [
            "Search-engine results are incomplete and may be stale.",
            "This tool does not access private school systems or retrieve student/guardian identity databases.",
            "Exposure indicators are leads for authorized verification, not proof of a breach.",
            "No leaked personal records are downloaded, reproduced, or redistributed."
        ]
    }
    (OUT / f"{stem}.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    with (OUT / f"{stem}.csv").open("w", newline="", encoding="utf-8-sig") as fp:
        w = csv.DictWriter(fp, fieldnames=list(asdict(items[0]).keys()) if items else
            ["query","title","url","domain","snippet","source_engine","exposure_signal"])
        w.writeheader()
        for x in items: w.writerow(asdict(x))
    rows = []
    for x in items:
        rows.append(f"<tr><td>{html.escape(x.source_engine)}</td><td>{html.escape(x.title)}</td><td>{html.escape(x.domain)}</td><td><a href='{html.escape(x.url, quote=True)}'>Buka sumber</a></td><td>{html.escape(x.snippet)}</td><td>{'Perlu verifikasi' if x.exposure_signal else '—'}</td></tr>")
    page = f"""<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{APP}</title>
<style>body{{font:15px system-ui;max-width:1200px;margin:2rem auto;padding:0 1rem}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ddd;padding:8px;text-align:left}}th{{background:#eee}}.note{{padding:12px;background:#f5f5f5}}</style>
<h1>{APP}</h1><p>NPSN: <b>{html.escape(npsn)}</b> | Input nama: {html.escape(school)}</p>
<p>Waktu: {html.escape(report['generated_at_utc'])} | Query: {query_count} | Hasil unik: {len(items)}</p>
<div class="note">Laporan berbasis sumber publik. Indikasi paparan bukan bukti kebocoran. Jangan mengumpulkan atau menyebarkan data pribadi siswa/orang tua.</div>
<table><thead><tr><th>Mesin</th><th>Judul</th><th>Domain</th><th>Sumber</th><th>Cuplikan</th><th>Sinyal</th></tr></thead><tbody>{''.join(rows)}</tbody></table></html>"""
    (OUT / f"{stem}.html").write_text(page, encoding="utf-8")
    (OUT / f"{stem}.txt").write_text(
        f"{APP}\nNPSN: {npsn}\\nNama input: {school}\\nHasil unik: {len(items)}\\n"
        + "\n".join(f"- [{x.source_engine}] {x.title}\\n  {x.url}\\n  {x.snippet}" for x in items)
        + "\\n\\nCatatan: hasil publik tidak lengkap; sinyal paparan perlu verifikasi resmi.\\n", encoding="utf-8")
    return stem, len(items)

def self_test():
    assert canonical_url("https://www.example.com/a/?utm_source=x#frag") == "https://example.com/a"
    q = make_queries("12345678", "SMA Contoh")
    assert len(q) >= 20 and any("filetype:pdf" in x for x in q)
    print("SELF-TEST OK")

def main():
    ap = argparse.ArgumentParser(description=APP + " — pencarian intelijen institusi berbasis sumber publik")
    ap.add_argument("--npsn", help="NPSN 8 digit")
    ap.add_argument("--school", default="", help="Nama sekolah (opsional, memperkuat pencarian)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--workers", type=int, default=3, help="Jumlah query paralel (1-4)")
    args = ap.parse_args()
    if args.self_test: self_test(); return
    npsn = (args.npsn or input("Masukkan NPSN: ")).strip()
    if not re.fullmatch(r"\d{8}", npsn):
        print("NPSN harus terdiri dari 8 digit."); sys.exit(2)
    school = args.school or input("Nama sekolah (opsional, tekan Enter untuk lewati): ").strip()
    queries = make_queries(npsn, school)
    print(f"\n[{APP}] Memulai investigasi sumber publik untuk NPSN {npsn}")
    print(f"Query: {len(queries)} | Mesin: DuckDuckGo + Bing RSS | Tanpa API key/connector")
    findings = []
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 4))) as pool:
        futures = {pool.submit(run_search, q): q for q in queries}
        for i, fut in enumerate(as_completed(futures), 1):
            try: findings.extend(fut.result())
            except Exception as e: print(f"[!] Query gagal: {e}")
            print(f"  Progres {i}/{len(queries)} | kandidat terkumpul: {len(findings)}")
    stem, count = write_reports(npsn, school, findings, len(queries))
    print(f"\nSelesai. {count} hasil unik.")
    print(f"Laporan tersimpan di folder output/: {stem}.txt / .json / .csv / .html")
    print("Catatan: hasil mesin pencari bukan jaminan kelengkapan atau bukti kebocoran.")

if __name__ == "__main__":
    main()
