import re
from collections import defaultdict


ENTRY = re.compile(r"^([A-Za-z][A-Za-z0-9_.+-]*)=(.*)$")
SECTION = re.compile(r"^\[([^\[\]]+)\]$")


def descriptor_sections(data):
    """Read each [module] separately. Preserve repeated keys and SWORD continuations."""
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Early SWORD configuration files may use Latin-1.
        source = data.decode("latin-1")
    lines = iter(source.splitlines())
    fields = None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        section = SECTION.fullmatch(line)
        if section:
            if fields is not None:
                yield module_id, fields
            module_id = section.group(1)
            fields = defaultdict(list)
            continue
        pair = ENTRY.fullmatch(line)
        if fields is not None and pair:
            key, value = pair.groups()
            while value.endswith("\\"):
                continuation = next(lines, None)
                if continuation is None:
                    break
                value = value[:-1] + "\n" + continuation
            fields[key].append(value.strip())
    if fields is not None:
        yield module_id, fields
