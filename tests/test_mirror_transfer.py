import base64
import hashlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import mirror_transfer as transfer


URL = 'https://crosswire.org/modules/A.zip'
ITEM = {'kind': 'module', 'module': 'A', 'url': URL, 'version': 'current-catalog-value'}


def make_zip(files, *, compression=zipfile.ZIP_DEFLATED, day=1):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        for name, value in files.items():
            archive.writestr(zipfile.ZipInfo(name, (2026, 12, day, 0, 0, 0)), value, compress_type=compression)
    return buf.getvalue()


def raw_zip(prefix='', descriptor_dir='mods.d'):
    return make_zip({prefix + descriptor_dir + '/a.conf': '[A]\nVersion=1.0\n',
                     prefix + 'modules/texts/rawtext/A/ot': b'example'})


class Response(io.BytesIO):
    status = 200

    def __init__(self, data, headers=None, *, url=URL):
        super().__init__(data)
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v
        self.url = url
        self.bytes_read = 0

    def geturl(self):
        return self.url

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        return data


class TransferTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def fetch(self, item, previous, responses):
        with patch.object(transfer, 'urlopen', side_effect=responses) as opened:
            result = transfer.acquire(item, previous, self.work)
        return result, [c.args[0] for c in opened.call_args_list]

    def stored(self, result):
        return {**result, 'url': URL, 'path': None}

    def test_get_hashes_original_and_parses_every_transport(self):
        for archive in (raw_zip(), raw_zip('A.swd/'), make_zip({'data.zip': raw_zip(descriptor_dir='newmods')})):
            with self.subTest(size=len(archive)):
                result, _ = self.fetch(ITEM, None, [Response(archive)])
                self.assertEqual(result['path'].read_bytes(), archive)
                self.assertEqual(result['sha256'], hashlib.sha256(archive).hexdigest())
                self.assertEqual((result['upstream_version'], result['module_ids'], result['archive_note']), ('1.0', ['A'], None))
                self.assertRegex(result['content_sha256'], r'^[0-9a-f]{64}$')
                self.assertEqual(transfer.inspect_archive(ITEM, result['path'])['content_sha256'], result['content_sha256'])
                os.unlink(result['path'])

    def test_zip_rebuilds_do_not_change_content_hash(self):
        conf = '[A]\nVersion=1.0\n'
        first = raw_zip()
        second = make_zip({'./modules/texts/rawtext/A/ot': b'example', 'mods.d/': b'',
                           r'mods.d\a.conf': conf}, day=12, compression=zipfile.ZIP_STORED)
        a, _ = self.fetch(ITEM, None, [Response(first)])
        b, _ = self.fetch(ITEM, self.stored(a), [Response(second)])
        self.assertNotEqual(a['sha256'], b['sha256'])
        self.assertEqual(a['content_sha256'], b['content_sha256'])
        for path, payload, config in [('ot', b'changed', conf), ('nt', b'example', conf),
                                      ('ot', b'example', conf + 'About=changed\n')]:
            with self.subTest(path=path, payload=payload, config=config):
                modified = make_zip({'mods.d/a.conf': config, 'modules/texts/rawtext/A/' + path: payload})
                result, _ = self.fetch(ITEM, None, [Response(modified)])
                self.assertNotEqual(a['content_sha256'], result['content_sha256'])

    def test_windows_payload_rebuild_and_wrapper_changes(self):
        def signature(payload, setup=b'installer'):
            archive = make_zip({'setup.exe': setup, 'data.zip': payload})
            return self.fetch(ITEM, None, [Response(archive)])[0]['content_sha256']

        members = {'newmods/a.conf': '[A]\nVersion=1.0\n', 'modules/texts/A/ot': b'abc'}
        payload = make_zip(members)
        self.assertEqual(signature(payload), signature(make_zip(members, day=12)))
        self.assertNotEqual(signature(payload), signature(payload, b'new installer'))
        self.assertNotEqual(signature(payload), signature(make_zip({**members, 'modules/texts/A/ot': b'xyz'})))

    def test_missing_mismatched_or_ambiguous_modules_are_ineligible(self):
        descriptor = {'mods.d/a.conf': '[A]\nVersion=1.0\n'}
        data = {'modules/texts/A/ot': b'data'}
        for files in [
            {'modules/': b'', 'mods.d/': b''}, descriptor, data,
            {**descriptor, 'modules/texts/A/ot': b''},
            {**descriptor, 'modules.txt': b'not a module'},
            {**data, 'mods.d/a.conf': '[B]\nVersion=1.0\n'},
            {**data, 'mods.d/a.conf': '[A]\nDataPath=./modules/texts/B/\n'},
            {**data, 'mods.d/a.conf': '[A]\nDataPath=../modules/texts/A/\n'},
            {**data, **descriptor, 'mods.d/b.conf': '[A]\nVersion=2.0\n'},
        ]:
            with self.subTest(files=files):
                result, _ = self.fetch(ITEM, None, [Response(make_zip(files))])
                self.assertTrue(result['archive_note'])
                self.assertIsNone(result['content_sha256'])

    def test_use_the_matching_data_tree_for_descriptor_versions(self):
        files = {
            'A.swd/mods.d/old.conf': '[A]\nVersion=1.0\nDataPath=./modules/old/\n',
            'A.swd/mods.d/a.conf': '[A]\nVersion=1.1\nDataPath=./modules/a/\n'
                                   '[B]\nVersion=2.0\nDataPath=./modules/a/dict\n',
            'A.swd/modules/a/dict.dat': b'data',
        }
        for module, version in [('A', '1.1'), ('B', '2.0')]:
            item = {**ITEM, 'module': module}
            result, _ = self.fetch(item, None, [Response(make_zip(files))])
            self.assertEqual(result['module_ids'], ['A', 'B'])
            self.assertEqual(result['upstream_version'], version)
            self.assertIsNone(result['archive_note'])

    def test_crc_failure_in_module_data_and_nested_installer(self):
        files = {'mods.d/a.conf': '[A]\nVersion=1.0\n', 'modules/a/ot': b'original bytes'}
        corrupt = make_zip(files, compression=zipfile.ZIP_STORED).replace(b'original bytes', b'modified bytes')
        for archive in (corrupt, make_zip({'data.zip': corrupt})):
            with self.assertRaises(zipfile.BadZipFile):
                self.fetch(ITEM, None, [Response(archive)])
            self.assertEqual(list(self.work.iterdir()), [])

    def test_unsafe_or_duplicate_paths_fail_closed(self):
        files = {'mods.d/a.conf': '[A]\nVersion=1.0\n', 'modules/a/ot': b'original'}
        for name in ('../bad', 'modules/../../bad', '/absolute', r'C:\absolute', r'modules\a\ot',
                     './modules/a/ot', 'modules/a'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.fetch(ITEM, None, [Response(make_zip({**files, name: b'bad'}))])
            self.assertEqual(list(self.work.iterdir()), [])

    def test_nested_symlink_is_rejected_instead_of_counted_as_data(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w') as archive:
            archive.writestr('newmods/a.conf', '[A]\nVersion=1.0\n')
            link = zipfile.ZipInfo('modules/a/ot')
            link.external_attr = 0o120777 << 16
            archive.writestr(link, '../../other')
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            self.fetch(ITEM, None, [Response(make_zip({'data.zip': output.getvalue()}))])
        self.assertEqual(list(self.work.iterdir()), [])

    def test_sidecar_unchanged_reads_checksum_only(self):
        archive = raw_zip()
        digest = hashlib.sha256(archive).hexdigest()
        sidecar = URL + '.sha256'
        item = {**ITEM, 'checksum_url': sidecar}
        for text in (digest, f'{digest} *A.zip', f'SHA256 (A.zip) = {digest}'):
            with self.subTest(text=text):
                stored, _ = self.fetch(item, None, [Response(text.encode()), Response(archive)])
                result, requests = self.fetch(item, self.stored(stored), [Response(text.encode())])
                self.assertTrue(result['unchanged'])
                self.assertEqual(result['content_sha256'], stored['content_sha256'])
                self.assertIsNone(result['path'])
                self.assertEqual([r.full_url for r in requests], [sidecar])

    def test_checksum_manifest_exact_match_and_conflict(self):
        checksum = 'a' * 64
        unrelated = f'{checksum}  elsewhere/A.zip\n'
        item = {**ITEM, 'checksum_url': URL.rsplit('/', 1)[0] + '/SHA256SUMS'}
        for invalid in (unrelated, checksum, f'{checksum}  A.zip\n' + 'c' * 64 + '  A.zip'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.fetch(item, None, [Response(invalid.encode())])
        item = {**ITEM, 'checksum_url': URL + '.sha256', 'sha256': 'c' * 64}
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            self.fetch(item, None, [Response(checksum.encode())])

    def test_http_digest_and_bad_download(self):
        archive = raw_zip()
        encoded = base64.b64encode(hashlib.sha256(archive).digest()).decode()
        header = {'Content-Digest': f'sha-256=:{encoded}:'}
        result, _ = self.fetch(ITEM, None, [Response(archive, header)])
        self.assertEqual(result['sha256'], result['validators']['published_sha256'])
        second = Response(archive, header)
        skipped, _ = self.fetch(ITEM, self.stored(result), [second])
        self.assertTrue(skipped['unchanged'])
        self.assertEqual(second.bytes_read, 0)
        result['path'].unlink()
        with self.assertRaisesRegex(ValueError, 'disagree'):
            self.fetch(ITEM, None, [Response(archive + b'new bytes', header)])
        self.assertEqual(list(self.work.iterdir()), [])

    def test_strong_etag_reuses_304_and_200_without_read(self):
        archive = raw_zip()
        etag = '"input-42"'
        first, _ = self.fetch(ITEM, None, [Response(archive, {'ETag': etag})])
        response_headers = Message()
        response_headers['ETag'] = etag
        not_modified = HTTPError(URL, 304, 'Unchanged', response_headers, io.BytesIO())
        reused, requests = self.fetch(ITEM, self.stored(first), [not_modified])
        self.assertTrue(reused['unchanged'])
        self.assertEqual(requests[0].get_header('If-none-match'), etag)
        response = Response(archive, {'ETag': etag})
        reused, _ = self.fetch(ITEM, self.stored(first), [response])
        self.assertTrue(reused['unchanged'])
        self.assertEqual(response.bytes_read, 0)

    def test_redirect_weak_etag_and_timestamps_do_not_hide_changes(self):
        data = b'same size'
        new_data = b'new bytes'
        item = {**ITEM, 'kind': 'software'}
        for tag, url in [('W/"unchanged"', URL), ('"strong"', URL + '?new-resource')]:
            with self.subTest(tag=tag):
                headers = {'ETag': tag, 'Last-Modified': 'Tue, 08 Dec 2026 09:24:53 GMT'}
                old, _ = self.fetch(item, None, [Response(data, headers)])
                new, requests = self.fetch(item, self.stored(old), [Response(new_data, headers, url=url)])
                self.assertFalse(new['unchanged'])
                self.assertEqual(new['path'].read_bytes(), new_data)
                self.assertIsNone(requests[0].get_header('If-modified-since'))
                self.assertIsNone(new['upstream_version'])

    def test_changed_published_digest_overrides_old_etag(self):
        item = {**ITEM, 'kind': 'software'}
        headers = {'ETag': '"not-updated"'}
        old, _ = self.fetch(item, None, [Response(b'old', headers)])
        item['sha256'] = hashlib.sha256(b'new').hexdigest()
        new, requests = self.fetch(item, self.stored(old), [Response(b'new', headers)])
        self.assertIsNone(requests[0].get_header('If-none-match'))
        self.assertEqual(new['sha256'], item['sha256'])

    def test_placeholders_and_invalid_responses(self):
        for data in (b'', make_zip({})):
            result, _ = self.fetch(ITEM, None, [Response(data)])
            self.assertTrue(result['placeholder'])
            result['path'].unlink()
        with self.assertRaises(zipfile.BadZipFile):
            self.fetch(ITEM, None, [Response(b'upstream returned HTML')])
        self.assertEqual(list(self.work.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
