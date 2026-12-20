import json
import io
from contextlib import redirect_stdout
import gzip
import hashlib
import unittest
from scripts import refresh as r


class RefreshTests(unittest.TestCase):
    def test_cvss_preference(self):
        def score(v, base, source):
            return {'type': source, 'cvssData': {'version': v, 'baseScore': base}}
        metrics = {'cvssMetricV31': [score('3.1', 9.5, 'Primary')],
                   'cvssMetricV40': [score('4.0', 8.2, 'Secondary'), score('4.0', 8.4, 'Primary')]}
        self.assertEqual(r.cvss(metrics), (8.4, '4.0'))
        self.assertEqual(r.cvss({}), (None, None))

    def test_feeds_fail_closed(self):
        self.assertRaises(ValueError, r.build, {'vulnerabilities': [], 'count': 0}, {}, '2025-11-02', {})
        for bad in [float('nan'), float('inf'), -1, None, True, '1.0', 1.01]:
            self.assertRaises(ValueError, r.check_score, bad, 1)
        self.assertRaises(ValueError, r.check_date, '9999-12-31')

    def test_coverage_and_limits(self):
        data = json.loads(r.OUTPUT.read_text(encoding='utf-8'))
        self.assertLess(r.OUTPUT.stat().st_size, 4_000_000)
        for k in ('asOf', 'kevDate', 'epssDate'):
            r.check_date(data[k])
        self.assertLessEqual(max(data['kevDate'], data['epssDate']), data['asOf'])
        for field, minimum in [('epss', .8), ('cvss', .65)]:
            self.assertGreaterEqual(sum(i[field] is not None for i in data['items']) / len(data['items']), minimum)


    def test_tw_boundaries_and_latest(self):
        def entry(path,date,ids):
            return f'<item><link>{path}</link><pubDate>{date}</pubDate><title>{ids}</title></item>'
        xml='<rss><channel>'+entry(r.NICS+'old','2025-01-01','CVE-2025-1000')+entry(
            r.NICS+'valid_1','2025-02-01','CVE-2025-1000、cve-2025-1200 CVE-2025-999')+entry(
            r.NICS+'../bad','2025-03-01','CVE-2025-1300')+'</channel></rss>'
        result=r.parse_tw(xml.encode())
        self.assertEqual({row['id'] for row in result},{'CVE-2025-1000','CVE-2025-1200'})
        self.assertEqual({row['path'] for row in result},{'valid_1'})
        self.assertRaises(ValueError,r.parse_tw,b'<!DOCTYPE test><rss/>')

    def test_recent_integrity_and_rejected(self):
        cve={'id':'CVE-2025-2000','published':'2025-01-02','descriptions':[{'lang':'en','value':'WordPress preview https://example.org'}]}
        doc={'version':'2.0','totalResults':2,'timestamp':r.TODAY.isoformat(),
             'vulnerabilities':[{'cve':cve},{'cve':{'vulnStatus':'Rejected'}}]}
        body=json.dumps(doc).encode()
        raw=gzip.compress(body)
        info=f'gzSize:{len(raw)}\nsize:{len(body)}\nsha256:{hashlib.sha256(body).hexdigest().upper()}'.encode()
        rows=r.parse_recent(info,raw)
        self.assertEqual(len(rows),1)
        self.assertTrue(rows[0]['wp'])
        self.assertEqual(rows[0]['title'],'WordPress preview')
        self.assertRaises(ValueError,r.parse_recent,info+b'0',raw)
        self.assertRaises(ValueError,r.parse_recent,info,raw[:-1])

    def test_failed_source_cannot_replace_healthy_sibling(self):
        row={'date':'2025-01-01','id':'CVE-2025-1111'}
        old={'asOf':'2025-01-01','ok':True,'items':[row]}
        feeds=[('tw',lambda:[],1),('recent',lambda:[row],1)]
        with redirect_stdout(io.StringIO()) as log:
            out=r.collect_alerts({'tw':old},feeds)
        self.assertIn('::warning::tw',log.getvalue())
        self.assertEqual(out['tw'],dict(old,ok=False))
        self.assertTrue(out['recent']['ok'])
        self.assertRaises(ValueError,r.collect_alerts,{},feeds)

    def test_supplemental_snapshots(self):
        data=json.loads(r.ALERTS.read_bytes())
        for key in ('tw','recent'):
            r.check_date(data[key]['asOf'])
            self.assertGreaterEqual(len(data[key]['items']),50)
        self.assertLess(r.ALERTS.stat().st_size,12_000_000)


if __name__ == '__main__':
    unittest.main()
