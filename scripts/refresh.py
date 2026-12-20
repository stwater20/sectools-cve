#!/usr/bin/env python3
"""Build a small, defensive-only KEV inventory. No API keys or external packages."""
import csv
import datetime as dt
import gzip
import io
import json
import math
import os
from pathlib import Path
import re
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'data' / 'kev.json'
SOURCES = {
    'kev': 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
    'epss': 'https://epss.cyentia.com/epss_scores-current.csv.gz',
    'nvd': 'https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev'
}
ID_RE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')
TODAY = dt.datetime.now(dt.timezone.utc).date()


def download(url, limit=64_000_000):
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'SecTools-CVE/1.0 (+https://cve.sectools.tw/)'})
            with urllib.request.urlopen(request, timeout=65) as response:
                if not response.url.startswith('https:'):
                    raise ValueError('Insecure redirect')
                payload = response.read(limit + 1)
                if not payload or len(payload) > limit:
                    raise ValueError('Unexpected download size')
                return payload
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(8 * (attempt + 1))


def check_date(value):
    day = dt.date.fromisoformat(value)
    if day > TODAY:
        raise ValueError(f'Data date in the future {day}')
    return value


def check_score(value, maximum):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError(f'Invalid score {value!r}')
    return value


def cvss(metrics):
    for field, version in [('cvssMetricV40', '4.0'), ('cvssMetricV31', '3.1'), ('cvssMetricV30', '3.0')]:
        rows = sorted(metrics.get(field, []), key=lambda x: x.get('type') != 'Primary')
        for entry in rows:
            metric = entry.get('cvssData') or {}
            if metric.get('version') == version and metric.get('baseScore') is not None:
                return (check_score(metric['baseScore'], 10), version)
    return None, None


def fetch_cvss():
    result, start = {}, 0
    while start < 12000:
        url = SOURCES['nvd'] + (f'&startIndex={start}' if start else '')
        data = json.loads(download(url))
        batch = data['vulnerabilities']
        if not batch or data['startIndex'] != start:
            raise ValueError('Missing NVD page')
        for row in batch:
            cve = row['cve']
            result[cve['id']] = cvss(cve.get('metrics', {}))
        start += len(batch)
        if start >= data['totalResults']:
            return result
        time.sleep(7)
    raise ValueError('Unexpected NVD size')


def fetch_epss(ids):
    scores = {}
    with gzip.GzipFile(fileobj=io.BytesIO(download(SOURCES['epss'], 15_000_000))) as zipped:
        with io.TextIOWrapper(zipped, encoding='utf-8') as stream:
            day = check_date(stream.readline().split('score_date:')[1][:10])
            if (TODAY - dt.date.fromisoformat(day)).days > 7:
                raise ValueError('Stale EPSS feed')
            for row in csv.DictReader(stream):
                if row['cve'] in ids:
                    scores[row['cve']] = check_score(float(row['epss']), 1)
    return day, scores


def text(source, field):
    value = ' '.join(source[field].split())
    if not value or len(value) > 512:
        raise ValueError(f'Unexpected {field}')
    return value


def build(kev, scores, epss_day, cvss_scores):
    rows = {}
    for item in kev['vulnerabilities']:
        key = item['cveID']
        if key in rows or not ID_RE.fullmatch(key):
            raise ValueError('Invalid or duplicate CVE')
        score, version = cvss_scores.get(key, (None, None))
        due = dt.date.fromisoformat(item['dueDate']).isoformat()
        rows[key] = dict(id=key, vendor=text(item, 'vendorProject'), product=text(item, 'product'),
                         title=text(item, 'vulnerabilityName'), added=check_date(item['dateAdded']), due=due,
                         ransom=item['knownRansomwareCampaignUse'] == 'Known',
                         cwe=[v for v in (item.get('cwes') or []) if re.fullmatch(r'CWE-\d+', v)],
                         cvss=score, version=version, epss=scores.get(key))
    if len(rows) != kev['count'] or len(rows) < 1000:
        raise ValueError('Incomplete KEV data')
    for field, ratio in [('epss', .8), ('cvss', .65)]:
        count = sum(r[field] is not None for r in rows.values())
        if count < ratio * len(rows):
            raise ValueError(f'Low {field} coverage: {count}')
        print(f'{field}: {count}/{len(rows)}')
    return {'asOf': TODAY.isoformat(), 'kevDate': check_date(kev['dateReleased'][:10]),
            'epssDate': epss_day, 'items': sorted(rows.values(), key=lambda r: (r['added'], r['id']), reverse=True)}


def main():
    kev = json.loads(download(SOURCES['kev'], 15_000_000))
    print(kev['count'], 'KEV records from', kev['dateReleased'])
    cvss_scores = fetch_cvss()
    day, scores = fetch_epss({item['cveID'] for item in kev['vulnerabilities']})
    result = build(kev, scores, day, cvss_scores)
    if OUTPUT.exists():
        old = json.loads(OUTPUT.read_text(encoding='utf-8'))
        if len(result['items']) < .98 * len(old['items']) or any(result[k] < old[k] for k in ('kevDate', 'epssDate', 'asOf')):
            raise ValueError('Unexpected data regression, keeping previous file')
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temporary = OUTPUT.with_suffix('.tmp')
    temporary.write_text(json.dumps(result, ensure_ascii=False, separators=(',', ':'), allow_nan=False) + '\n', encoding='utf-8')
    os.replace(temporary, OUTPUT)
    print(f'Updated {OUTPUT.name}: {OUTPUT.stat().st_size} bytes')


if __name__ == '__main__':
    main()
