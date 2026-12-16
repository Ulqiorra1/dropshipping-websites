#!/usr/bin/env python3
"""VirusTotal toplu alan adi tarayici (API v3, sadece standart kutuphane).

Kullanim:
    export VT_API_KEY=anahtarin
    python3 vt_scan.py [domains.txt] [sonuc.csv]

Ucretsiz API siniri: dakikada 4 istek, gunde 500. Script bu siniri gozetir.
Mevcut sonuc.csv varsa, orada olan alan adlarini atlar (kaldigi yerden devam eder).
Not: Bu sorgu VirusTotal'in mevcut analizini getirir; siteyi yeniden taramaz.
"""
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://www.virustotal.com/api/v3/domains/{}"
DELAY = 16  # saniye; dakikada 4 istegin altinda kalir
FIELDS = ["domain", "durum", "zararli", "supheli", "temiz", "taranmamis",
          "itibar", "kategoriler", "son_analiz", "baglanti"]


def query(domain, key):
    req = urllib.request.Request(API.format(domain), headers={"x-apikey": key})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None  # VT'de kayit yok
            if e.code == 429:
                time.sleep(60)
                continue
            if e.code in (401, 403):
                sys.exit(f"API anahtari reddedildi (HTTP {e.code}).")
            raise
        except urllib.error.URLError:
            time.sleep(5)
    raise RuntimeError("istek basarisiz")


def row_for(domain, data):
    link = f"https://www.virustotal.com/gui/domain/{domain}"
    if data is None:
        return dict(domain=domain, durum="kayit yok", baglanti=link)
    a = data["data"]["attributes"]
    s = a.get("last_analysis_stats", {})
    mal, sus = s.get("malicious", 0), s.get("suspicious", 0)
    last = a.get("last_analysis_date")
    return dict(
        domain=domain,
        durum="ZARARLI" if mal else "SUPHELI" if sus else "temiz",
        zararli=mal, supheli=sus, temiz=s.get("harmless", 0),
        taranmamis=s.get("undetected", 0), itibar=a.get("reputation", ""),
        kategoriler="; ".join(sorted(set(a.get("categories", {}).values()))),
        son_analiz=time.strftime("%Y-%m-%d", time.gmtime(last)) if last else "",
        baglanti=link,
    )


def main():
    key = os.environ.get("VT_API_KEY")
    if not key:
        sys.exit("VT_API_KEY ortam degiskeni tanimli degil.")
    src = sys.argv[1] if len(sys.argv) > 1 else "virustotal-domains.txt"
    out = sys.argv[2] if len(sys.argv) > 2 else "vt-results.csv"

    domains = [d.strip() for d in open(src) if d.strip()]
    done = set()
    if os.path.exists(out):
        with open(out, newline="") as f:
            done = {r["domain"] for r in csv.DictReader(f)}
    todo = [d for d in domains if d not in done]
    print(f"{len(todo)} alan adi taranacak ({len(done)} onceden bitmis).")

    new_file = not os.path.exists(out)
    with open(out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        for i, d in enumerate(todo, 1):
            try:
                row = row_for(d, query(d, key))
            except Exception as e:
                row = dict(domain=d, durum=f"hata: {e}")
            w.writerow(row)
            f.flush()
            print(f"[{i}/{len(todo)}] {d}: {row['durum']}")
            if i < len(todo):
                time.sleep(DELAY)
    print(f"Bitti -> {out}")


if __name__ == "__main__":
    main()
