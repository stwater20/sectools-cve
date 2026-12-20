import json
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


if __name__ == '__main__':
    unittest.main()
