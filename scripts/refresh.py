#!/usr/bin/env python3
"""Build a defensive KEV inventory and separate NVD/Taiwan bulletin index. No API keys or external packages."""
import csv
import datetime as dt
import gzip
import hashlib
import xml.etree.ElementTree as ET
import io
import json
import math
import ssl
import subprocess
import os
from pathlib import Path
import zlib
import re
import time
import urllib.error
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
        except urllib.error.URLError as err:
            # Some macOS Python builds lack TLS 1.3. Keep TLS and certificate checks enabled.
            if isinstance(err.reason, ssl.SSLError):
                try:
                    payload = subprocess.check_output(['curl','--proto','=https','--proto-redir','=https',
                                                       '--max-time','50','--max-filesize',str(limit),'-fsSL',url])
                    if not payload or len(payload)>limit:
                        raise ValueError('Unexpected download size')
                    return payload
                except subprocess.CalledProcessError as failure:
                    raise OSError('HTTPS download failed') from failure
            if attempt == 2:
                raise
            time.sleep(8 * (attempt + 1))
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


ALERTS = OUTPUT.with_name('alerts.json')
NICS = 'https://www.nics.nat.gov.tw/core_business/information_security_information_sharing/Vulnerability_Alert_Announcements/'
NVD_FEED = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent'


def parse_tw(raw):
    if re.search(br'<!DOCTYPE|<!ENTITY', raw, re.I):
        raise ValueError('Unexpected XML declaration')
    rows = {}
    for item in ET.fromstring(raw).findall('channel/item'):
        link = (item.findtext('link') or '').strip()
        if not link.startswith(NICS) or not re.fullmatch('[a-zA-Z0-9_-]{1,120}', link[len(NICS):]):
            continue
        title = ' '.join((item.findtext('title') or '').split())
        date = dt.date.fromisoformat(item.findtext('pubDate')[:10])
        if date > TODAY + dt.timedelta(days=1):
            raise ValueError('Future alert')
        for key in re.findall(r'(?<![A-Z0-9])CVE-[0-9]{4}-[0-9]{4,19}(?![A-Z0-9])', title.upper()):
            if key not in rows or rows[key]['date'] < date.isoformat():
                rows[key] = dict(id=key, date=date.isoformat(), title=title[:240], path=link[len(NICS):])
    return list(rows.values())


def parse_recent(meta, raw):
    info = dict(line.split(':', 1) for line in meta.decode().splitlines() if ':' in line)
    if len(raw) != int(info['gzSize']) or not 0 < int(info['size']) <= 100_000_000:
        raise ValueError('Invalid NVD size')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        body = stream.read(int(info['size'])+1)
    if len(body) != int(info['size']) or hashlib.sha256(body).hexdigest() != info['sha256'].strip().lower():
        raise ValueError('Invalid NVD digest')
    doc = json.loads(body)
    if doc.get('version') != '2.0' or doc['totalResults'] != len(doc['vulnerabilities']):
        raise ValueError('Incomplete recent feed')
    day = dt.date.fromisoformat(check_date(doc['timestamp'][:10]))
    if (TODAY-day).days > 2:
        raise ValueError('Stale recent feed')
    rows = {}
    for record in doc['vulnerabilities']:
        c = record['cve']
        if c.get('vulnStatus','').lower() == 'rejected':
            continue
        key = c['id']
        if not ID_RE.fullmatch(key) or key in rows:
            raise ValueError('Unexpected recent identifier')
        score, version = cvss(c.get('metrics', {}))
        cwes = sorted({d['value'] for w in c.get('weaknesses', []) for d in w.get('description', [])
                       if re.fullmatch('CWE-[0-9]{1,6}', d.get('value',''))})
        original = next((d['value'] for d in c.get('descriptions', []) if d.get('lang')=='en'), '')
        # Display a short text-only preview. Discard links and examples from the record.
        clean = re.split(r'(?i)https?://|<|```|\\x[0-9A-F]{2}|(?:proof.of.concept|for example)\b', original)[0]
        clean = ' '.join(re.sub(r'[\u202a-\u202e\u2066-\u2069]', '', clean).split())
        title = clean if len(clean)<=165 else clean[:165].rsplit(' ',1)[0]+'…'
        rows[key] = dict(id=key, date=check_date(c['published'][:10]), title=title, cwe=cwes,
                         cvss=score, version=version, wp=bool(re.search(r'\bWordPress\b', original,re.I)))
    return list(rows.values())


def recent():
    for attempt in range(2):
        try:
            return parse_recent(download(NVD_FEED+'.meta', 4096), download(NVD_FEED+'.json.gz', 25_000_000))
        except ValueError:
            if attempt:
                raise
            time.sleep(5)


def collect_alerts(previous, feeds):
    data = {}
    for name, fetch, minimum in feeds:
        old = previous.get(name)
        try:
            rows = sorted(fetch(), key=lambda row:(row['date'],row['id']), reverse=True)
            if len(rows)<minimum or (old and (rows[0]['date']<old['items'][0]['date'] or
                                           (name=='tw' and len(rows)<len(old['items'])*.75))):
                raise ValueError('Incomplete supplemental feed')
            data[name] = {'asOf':TODAY.isoformat(), 'ok':True, 'items':rows}
        except (ValueError,KeyError,TypeError,IndexError,ET.ParseError,OSError,EOFError,zlib.error) as err:
            if not old or not old['items']:
                raise
            print(f'::warning::{name} unavailable ({type(err).__name__}), keeping verified snapshot')
            data[name] = dict(old, ok=False)
        print(name, len(data[name]['items']), 'identifiers as of', data[name]['asOf'])
    return data


def refresh_alerts():
    previous = json.loads(ALERTS.read_bytes()) if ALERTS.exists() else {}
    feeds = [('recent', recent, 50), ('tw', lambda: parse_tw(download('https://www.nics.nat.gov.tw/RSS2.xml', 8_000_000)), 50)]
    data = collect_alerts(previous, feeds)
    data['license'] = 'CVE © 1999–2026 The MITRE Corporation. See NOTICE.txt in this directory.'
    temporary = ALERTS.with_suffix('.tmp')
    temporary.write_text(json.dumps(data, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n', encoding='utf-8')
    os.replace(temporary, ALERTS)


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
    refresh_alerts()
    print(f'Updated {OUTPUT.name}: {OUTPUT.stat().st_size} bytes')


if __name__ == '__main__':
    main()
