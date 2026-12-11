import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import mirror_software as software


def index(*entries):
    return ('<title>Index of files</title>' + ''.join(f'<a href="{name}">{name}</a>' for name in entries)).encode()


class ReleaseDiscoveryTest(unittest.TestCase):
    def test_published_releases_companions_and_boundaries(self):
        listings = {
            'source/': index('sword-1.9.0/', 'v1.9/', 'icu-sword/', '../', 'https://example.org/file'),
            'source/v1.9/': index('sword-1.9.0.tar.gz', 'sword-1.9.0/', 'SHA256SUMS'),
            'source/v1.9/SHA256SUMS': b'2' * 64 + b'  sword-1.9.0.tar.gz\n',
            'source/icu-sword/': index('icu-sword-4.2.1.tar.gz'),
            'frontend/': index('win32/'), 'frontend/win32/': index('sword-win32-1.7.3.exe'),
            'iso/': index('latest/', 'sword20220115.iso', 'sword20220115.iso.md5'),
            'utils/': index('sword-utilities-1.6.2-r2673.zip'),
            'dependencies/': index('apple/'), 'dependencies/apple/': index('sword-ios-6bcf3ad1/'),
            'dependencies/apple/sword-ios-6bcf3ad1/': index('SWORD.xcframework.tar.gz', 'SWORD.xcframework.tar.gz.sha256'),
        }
        listings = {software.SWORD + path: value for path, value in listings.items()}
        listings.update({
            software.PUB + 'jsword/': index('release/', 'nightly/'),
            software.PUB + 'jsword/release/': index('jsword-1.6-src.zip'),
            software.PUB + 'jsword/nightly/': index('bibledesktop-2.0-beta-20160325-bin.zip'),
            software.PUB + 'swordweb/': index('win32/'),
            software.PUB + 'swordweb/win32/': index('swordweb-win32-1.5.10.zip'),
        })
        items, errors = software.discover_software(listings.__getitem__)
        self.assertEqual(errors, [])
        entries = {entry['upstream_filename'] if 'upstream_filename' in entry else entry['filename']: entry for entry in items}
        self.assertEqual(entries['sword-1.9.0.tar.gz']['sha256'], '2' * 64)
        self.assertEqual(entries['sword-1.9.0.tar.gz']['version'], '1.9.0')
        self.assertEqual(entries['sword-1.9.0.tar.gz']['filename'], 'sword-1.9.0.tar.gz')
        self.assertEqual(entries['icu-sword-4.2.1.tar.gz']['package'], 'sword-software-icu-source')
        self.assertEqual(entries['sword-utilities-1.6.2-r2673.zip']['version'], '1.6.2-r2673')
        self.assertEqual(entries['sword20220115.iso']['version'], '20220115')
        self.assertNotIn('checksum_url', entries['sword20220115.iso'])
        self.assertEqual(entries['sword20220115.iso.md5']['kind'], 'software-checksum')
        self.assertEqual(entries['masterRepoList.conf']['kind'], 'metadata')
        sdk = entries['SWORD.xcframework.tar.gz']
        self.assertEqual(sdk['checksum_url'], sdk['url'] + '.sha256')
        self.assertEqual(sdk['version'], '6bcf3ad1')
        self.assertEqual(entries['jsword-1.6-src.zip']['package'], 'sword-software-jsword')
        desktop = entries['bibledesktop-2.0-beta-20160325-bin.zip']
        self.assertEqual(desktop['package'], 'sword-software-bibledesktop')
        self.assertEqual(desktop['version'], '2.0-beta-20160325')
        self.assertEqual(entries['swordweb-win32-1.5.10.zip']['version'], '1.5.10')
        self.assertTrue(all(entry['url'].startswith(software.PUB) for entry in items))
        self.assertEqual(len(set(entry['key'] for entry in items)), len(items))

    def test_partial_failure_still_discovers_healthy_releases(self):
        def read(url):
            if url.endswith('utils/'):
                raise OSError('temporarily unavailable')
            if url.endswith('source/'):
                return index('sword-2.0/')
            if url.endswith('source/sword-2.0/'):
                return index('COPYING')
            return index()
        items, errors = software.discover_software(read)
        self.assertTrue(any(item['url'].endswith('/sword-2.0/COPYING') for item in items))
        self.assertEqual(len(errors), 1)
        self.assertIn('utils/', errors[0])


if __name__ == '__main__':
    unittest.main()
