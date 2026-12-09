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


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, value in files.items():
            archive.writestr(name, value)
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
                os.unlink(result['path'])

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
