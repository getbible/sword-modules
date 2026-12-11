"""Discover the SWORD project's release archives on CrossWire's own distribution server.

Source releases, patches, frontends, utilities, SDK dependencies and installation
media are kept with their notices and original checksum or signature companions.
The ISO's browsable copy and expanded source trees covered by an upstream archive
are redundant. Module repositories are handled separately by mirror_catalogs.
"""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
import re
from urllib.parse import quote

from mirror_catalogs import MASTER, PUB, SWORD, advertised_digests, component, fetch, parse_listing


RELEASE_TREES = ('source/', 'frontend/', 'utils/', 'dependencies/', 'iso/')
SIBLING_TREES = ('jsword/', 'swordweb/')
ARCHIVE_SUFFIXES = ('.tar.gz', '.tar.bz2', '.tar.xz', '.tgz', '.zip', '.aar', '.jar')
COMPANION_SUFFIX = re.compile(r'\.(?:md5|sha1|sha256(?:sum)?|sha512|asc|sig)$', re.I)
VERSION = re.compile(r'(?<![A-Za-z0-9])(?:v)?(\d+(?:\.\d+)+(?:[a-z]\d*)?(?:-r\d+)?)(?=$|[^A-Za-z0-9])', re.I)


def _url(directory):
    return (PUB if directory.startswith(SIBLING_TREES) else SWORD) + quote(directory, safe='/')


def _listing(directory, read):
    url = _url(directory)
    links = parse_listing(url, read(url))
    return links, advertised_digests(links, read)


def _version(directory, filename):
    bare = COMPANION_SUFFIX.sub('', filename)
    if directory.startswith('jsword/'):
        nightly = re.search(r'-(\d+(?:\.\d+)+-beta-\d{8})-', bare)
        if nightly:
            return nightly.group(1)
    if directory == 'iso/':
        media = re.fullmatch(r'sword(\d{8}(?:beta)?)\.iso(?:\.gz)?', bare, re.I)
        if media:
            return media.group(1)
    # The build directory names mobile SDK snapshots by their upstream commit.
    commit = re.search(r'/sword-(?:android|ios)-([0-9a-f]{8,40})/', directory)
    if commit:
        return commit.group(1)
    match = VERSION.search(bare)
    if match:
        return match.group(1)
    if directory.startswith('dependencies/'):
        match = VERSION.search(directory.rsplit('/', 2)[-2])
        if match:
            return match.group(1)
    return None


def _package(directory, filename):
    parts = directory.rstrip('/').split('/')
    if parts[0] == 'jsword':
        return 'sword-software-bibledesktop' if filename.lower().startswith('bibledesktop-') else 'sword-software-jsword'
    if parts[0] == 'source':
        return 'sword-software-icu-source' if 'icu-sword' in parts else 'sword-software-engine-source'
    if parts[0] == 'iso':
        return 'sword-software-install-media' if len(parts) == 1 else 'sword-software-cd-' + '-'.join(parts[1:]).lower()
    # Related frontends, operating systems and mobile toolchains are kept together.
    return 'sword-software-' + '-'.join(parts[:2]).lower()


def _item(directory, link, claim):
    filename = link.name
    path = directory + filename
    item = {
        'key': 'crosswire-software/' + path,
        'package': re.sub(r'[^a-z0-9.-]+', '-', _package(directory, filename)),
        'version': _version(directory, filename), 'url': link.url,
        'filename': (component(filename) if directory.startswith('source/')
                     else component(directory.rstrip('/')) + '--' + component(filename)),
        'upstream_filename': filename,
        'kind': 'software', 'origin': 'crosswire-software', 'variant': directory.rstrip('/'), **claim,
    }
    if COMPANION_SUFFIX.search(filename):
        item['kind'] = 'software-checksum' if not filename.lower().endswith(('.asc', '.sig')) else 'software-signature'
    return item


def discover_software(read=fetch):
    """Return discoverable release items and isolated index errors for an incomplete run."""
    master = 'masterRepoList.conf'
    items = [{'key': 'crosswire-software/' + master, 'package': 'sword-repository-list',
              'version': None, 'filename': master, 'url': MASTER,
              'kind': 'metadata', 'origin': 'crosswire-software', 'variant': 'installer'}]
    errors = []
    pending = deque(RELEASE_TREES + SIBLING_TREES)
    expanded = []
    archived_trees = set()
    with ThreadPoolExecutor(max_workers=4) as pool:
        while pending or expanded:
            if not pending:
                # These trees have already been unpacked by CrossWire. Crawl one
                # only when no corresponding source archive was discovered.
                pending.extend(path for path in expanded
                               if path.rstrip('/').rsplit('/', 1)[-1] not in archived_trees)
                expanded.clear()
            batch = [pending.popleft() for _ in range(min(12, len(pending)))]
            listings = [(directory, pool.submit(_listing, directory, read)) for directory in batch]
            for directory, future in listings:
                try:
                    links, claims = future.result()
                except (OSError, HTTPException, ValueError) as exc:
                    errors.append(f'{_url(directory)}: {exc}')
                    continue
                for name, link in sorted(links.items()):
                    if link.directory:
                        continue
                    items.append(_item(directory, link, claims.get(name, {})))
                    if directory.startswith('source/'):
                        for suffix in ARCHIVE_SUFFIXES:
                            if name.endswith(suffix):
                                archived_trees.add(name.removesuffix(suffix))
                                break
                for child in sorted(name for name, link in links.items() if link.directory):
                    path = directory + child + '/'
                    if path == 'iso/latest/':  # Browsable contents of a published ISO.
                        continue
                    if directory.startswith('source/') and re.fullmatch(r'sword-\d[\w.-]*', child):
                        expanded.append(path)
                    else:
                        pending.append(path)
    return sorted(items, key=lambda item: item['key']), sorted(errors)
