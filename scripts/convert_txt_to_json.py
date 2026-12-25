"""Convert managed TXT rule sets to JSON and SRS using only Python's stdlib."""

import argparse
from collections import deque
import filecmp
import ipaddress
import json
from pathlib import Path
import re
import stat
import sys
import tempfile
import zlib

BASE_DIR = Path(__file__).resolve().parent.parent
RULE_NAMES = ("direct", "lan", "override", "proxy", "reject", "us")
RULE_TYPES = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain_suffix",
    "DOMAIN-KEYWORD": "domain_keyword",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
    "PROCESS-NAME": "process_name",
}
DOMAIN_RULE_TYPES = frozenset({"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"})
SRS_VERSION = 2
SUPPORTED_SRS_VERSIONS = (1, 2)
# Wire tags from sing-box's common/srs/binary.go; independent of TXT rule names.
SRS_RULE_DEFAULT = 0
SRS_ITEM_DOMAIN = 2
SRS_ITEM_DOMAIN_KEYWORD = 3
SRS_ITEM_IP_CIDR = 6
SRS_ITEM_PROCESS_NAME = 11
SRS_ITEM_FINAL = 0xFF
# Keep this explicit: adding a TXT field must not silently bypass its SRS encoder.
SRS_SUPPORTED_FIELDS = frozenset({"domain", "domain_suffix", "domain_keyword", "ip_cidr", "process_name"})
SKIPPABLE_TYPES = frozenset({"USER-AGENT"})
TRAILING_COMMENT = re.compile(r"\s+(?://|#|;)")


def uvarint(value):
    """Encode an unsigned base-128 integer (Go encoding/binary format)."""
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def sized_bytes(value):
    return uvarint(len(value)) + value


def append_string_list(buffer, values):
    """Append an SRS length-prefixed list of UTF-8 strings without an extra buffer."""
    buffer.extend(uvarint(len(values)))
    for value in values:
        buffer.extend(sized_bytes(value.encode("utf-8")))


def encode_domain_matcher(domains, suffixes, *, srs_version=SRS_VERSION):
    """Serialize a breadth-first succinct trie with SRS v1/v2 suffix markers.

    Format references (wire compatibility, no runtime dependencies):
    github.com/SagerNet/sing/blob/v0.7.0/common/domain/{matcher,set}.go
    A suffix without a leading dot includes the root and all subdomains;
    a leading dot matches subdomains only. SRS v2 uses rootLabel ('\\n') to
    store root+subdomain suffixes once instead of duplicating them as in v1.
    Reverse Unicode characters before UTF-8 encoding, as the official matcher does.
    """
    if srs_version not in SUPPORTED_SRS_VERSIONS:
        raise ValueError(f"unsupported SRS version: {srs_version}")
    suffixes = set(suffixes)
    if srs_version == 1:
        subdomains = {value if value.startswith(".") else "." + value for value in suffixes}
        keys = set(domains) - suffixes - subdomains
        keys.update(value for value in suffixes if not value.startswith("."))
        keys.update("\r" + value for value in subdomains)
        del subdomains
    else:
        keys = set(domains) - suffixes
        keys.update(("\r" if value.startswith(".") else "\n") + value for value in suffixes)
    encoded_keys = sorted(key[::-1].encode("utf-8") for key in keys)
    del keys, suffixes

    leaves, bitmap, labels = [], [], bytearray()

    def set_bit(words, index):
        while len(words) <= index // 64:
            words.append(0)
        words[index // 64] |= 1 << (index % 64)

    # A range contains sorted keys sharing a prefix of `depth` bytes.
    # Build the breadth-first layout directly, without a dict for every trie node.
    pending = deque([(0, len(encoded_keys), 0)])
    node_id = bitmap_index = 0
    while pending:
        start, end, depth = pending.popleft()
        # An exact-prefix key sorts before its descendants and marks this node's leaf.
        if start < end and len(encoded_keys[start]) == depth:
            set_bit(leaves, node_id)
            start += 1
        while start < end:
            label = encoded_keys[start][depth]
            next_start = start + 1
            while next_start < end and encoded_keys[next_start][depth] == label:
                next_start += 1
            labels.append(label)
            pending.append((start, next_start, depth + 1))
            bitmap_index += 1
            start = next_start
        set_bit(bitmap, bitmap_index)
        bitmap_index += 1
        node_id += 1
    del encoded_keys

    # SRS includes leaf words for all nodes, even when the final words are zero.
    leaves.extend([0] * ((node_id + 63) // 64 - len(leaves)))

    def words_bytes(words):
        return uvarint(len(words)) + b"".join(word.to_bytes(8, "big") for word in words)

    return b"\x00" + words_bytes(leaves) + words_bytes(bitmap) + sized_bytes(labels)


def parse_ip_network(value, *, strict=True):
    """Reject scope IDs that sing-box CIDR fields cannot preserve."""
    if "%" in str(value):
        raise ValueError("scoped IP addresses are not supported in rule sets")
    return ipaddress.ip_network(value, strict=strict)


def encode_ip_set(cidrs):
    """Encode the sorted union of inclusive IP ranges, separately by family.

    Wire format: SagerNet/sing-box v1.12.0 common/srs/ip_set.go.
    Range count is a fixed-width uint64; address lengths are uvarints.
    """
    ranges = []
    for cidr in cidrs:
        network = parse_ip_network(cidr)
        ranges.append((network.version, int(network.network_address), int(network.broadcast_address)))
    ranges.sort()
    merged = []
    for version, start, end in ranges:
        if merged and merged[-1][0] == version and start <= merged[-1][2] + 1:
            previous = merged[-1]
            merged[-1] = (version, previous[1], max(previous[2], end))
        else:
            merged.append((version, start, end))
    result = bytearray(b"\x01" + len(merged).to_bytes(8, "big"))
    for version, start, end in merged:
        width = 4 if version == 4 else 16
        result.extend(sized_bytes(start.to_bytes(width, "big")))
        result.extend(sized_bytes(end.to_bytes(width, "big")))
    return bytes(result)


def rule_groups(rules):
    """Keep process matching separate: sing-box combines it with network fields using AND."""
    network = {field: values for field, values in rules.items() if field != "process_name" and values}
    groups = [network] if network else []
    if rules.get("process_name"):
        groups.append({"process_name": rules["process_name"]})
    return groups


def encode_srs(rules, *, srs_version=SRS_VERSION):
    """Encode only the fields accepted by this TXT converter, as SRS v1 or v2.

    Layout: SagerNet/sing-box v1.12.0 common/srs/binary.go.
    Keep supported versions explicit; new rule types require explicit encoder support.
    """
    if srs_version not in SUPPORTED_SRS_VERSIONS:
        raise ValueError(f"unsupported SRS version: {srs_version}")
    unsupported = rules.keys() - SRS_SUPPORTED_FIELDS
    if unsupported:
        raise ValueError(f"unsupported SRS fields: {', '.join(sorted(unsupported))}")
    groups = rule_groups(rules)
    payload = bytearray(uvarint(len(groups)))
    for group in groups:
        payload.append(SRS_RULE_DEFAULT)
        if group.get("domain") or group.get("domain_suffix"):
            payload.append(SRS_ITEM_DOMAIN)
            payload.extend(
                encode_domain_matcher(
                    group.get("domain", []),
                    group.get("domain_suffix", []),
                    srs_version=srs_version,
                )
            )
        if group.get("domain_keyword"):
            payload.append(SRS_ITEM_DOMAIN_KEYWORD)
            append_string_list(payload, group["domain_keyword"])
        if group.get("ip_cidr"):
            payload.append(SRS_ITEM_IP_CIDR)
            payload.extend(encode_ip_set(group["ip_cidr"]))
        if group.get("process_name"):
            payload.append(SRS_ITEM_PROCESS_NAME)
            append_string_list(payload, group["process_name"])
        payload.extend((SRS_ITEM_FINAL, 0))  # End of items, invert=false.
    return b"SRS" + bytes([srs_version]) + zlib.compress(payload, level=9)


def parse_rule(line, skipped_types):
    """Validate one uncommented rule; return its type/value, or None for GEOIP."""
    parts = [part.strip() for part in line.split(",")]
    key = parts[0].upper()
    # Keep GEOIP in the source TXT, but omit it from JSON and SRS.
    if key == "GEOIP":
        return None
    if key not in RULE_TYPES and key not in skipped_types:
        raise ValueError(f"unsupported rule type: {parts[0]}")
    if len(parts) < 2 or not parts[1]:
        raise ValueError("missing rule value")
    is_ip = key in ("IP-CIDR", "IP-CIDR6")
    if len(parts) != 2 and not (
        is_ip and len(parts) == 3 and parts[2].lower() == "no-resolve"
    ):
        raise ValueError("unexpected extra fields (only IP no-resolve is supported)")
    value = parts[1]
    if key in skipped_types:
        return key, value
    if key != "PROCESS-NAME" and any(character.isspace() for character in value):
        raise ValueError("whitespace inside rule value")
    if key in DOMAIN_RULE_TYPES:
        # sing-box lowercases incoming hostnames at match time but does not lowercase rule entries.
        value = value.lower()
        if not value.strip("."):
            raise ValueError(f"invalid {key} value: {parts[1]}")
    if is_ip:
        network = parse_ip_network(value, strict=False)
        expected_version = 6 if key == "IP-CIDR6" else 4
        if network.version != expected_version:
            raise ValueError(f"IP version does not match {key}")
        value = str(network)
    return key, value


def prune_rules(rules):
    """Drop domains/suffixes covered by a broader suffix and collapse overlapping CIDRs."""
    suffixes = rules.get("domain_suffix", [])
    if suffixes:
        root_suffixes = {value for value in suffixes if not value.startswith(".")}
        dot_suffixes = {value for value in suffixes if value.startswith(".")}

        def covered_by_suffix(host, *, allow_exact):
            if allow_exact and host in root_suffixes:
                return True
            dot = host.find(".")
            while dot != -1:
                parent = host[dot + 1:]
                if parent in root_suffixes or f".{parent}" in dot_suffixes:
                    return True
                dot = host.find(".", dot + 1)
            return False

        if "domain" in rules:
            rules["domain"] = [
                host for host in rules["domain"]
                if not covered_by_suffix(host, allow_exact=True)
            ]
        rules["domain_suffix"] = [
            value for value in suffixes
            if (
                value[1:] not in root_suffixes and not covered_by_suffix(value[1:], allow_exact=False)
                if value.startswith(".")
                else not covered_by_suffix(value, allow_exact=False)
            )
        ]

    if "ip_cidr" in rules:
        v4 = []
        v6 = []
        for cidr in rules["ip_cidr"]:
            network = parse_ip_network(cidr)
            (v4 if network.version == 4 else v6).append(network)
        collapsed = [str(net) for net in ipaddress.collapse_addresses(v4)]
        collapsed.extend(str(net) for net in ipaddress.collapse_addresses(v6))
        rules["ip_cidr"] = collapsed

    return {field: values for field, values in rules.items() if values}


def process_file(txt_path, *, skip_unsupported_types=()):
    """Skip GEOIP during conversion; validate, normalize, deduplicate, and prune other rules."""
    txt_path = Path(txt_path)
    skipped_types = {key.upper() for key in skip_unsupported_types}
    if skipped_types - SKIPPABLE_TYPES:
        raise ValueError("only USER-AGENT can be explicitly skipped")
    skipped = {}
    rules = {field: {} for field in RULE_TYPES.values()}
    try:
        with txt_path.open(encoding="utf-8-sig") as source:
            for line_number, raw_line in enumerate(source, 1):
                line = raw_line.strip()
                if not line or line.startswith(("#", "//", ";")):
                    continue
                # Existing TXT rules may use whitespace-separated trailing comments.
                line = TRAILING_COMMENT.split(line, maxsplit=1)[0].rstrip()
                try:
                    parsed = parse_rule(line, skipped_types)
                except ValueError as error:
                    raise ValueError(f"{txt_path}:{line_number}: {error}") from error
                if parsed is None:
                    continue
                key, value = parsed
                if key in skipped_types:
                    skipped[key] = skipped.get(key, 0) + 1
                else:
                    rules[RULE_TYPES[key]][value] = None
    except UnicodeDecodeError as error:
        raise ValueError(f"{txt_path}: invalid UTF-8 input: {error.reason}") from error
    for key, count in skipped.items():
        print(f"{txt_path}: skipped {count} {key} rules (explicitly requested; no sing-box equivalent)", file=sys.stderr)
    deduplicated = {field: list(values) for field, values in rules.items() if values}
    return prune_rules(deduplicated)


def plan_publication(outputs):
    """Check all targets and comparisons before replacing any published file."""
    planned = []
    for temporary, path, count in outputs:
        # Validate the destination entry without following symlinks.
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            mode = 0
        else:
            if stat.S_ISDIR(mode):
                raise IsADirectoryError(f"Output target is a directory: {path}")
            if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                raise ValueError(f"Output target is not a regular file or symbolic link: {path}")
        # Replace symlinks even if equal now: their targets may change during publication.
        unchanged = stat.S_ISREG(mode) and filecmp.cmp(path, temporary, shallow=False)
        planned.append((temporary, path, count, unchanged))
    return planned


def stage_rule_set(txt_path, output_dir, staging_dir, *, skip_unsupported_types=(), srs_version=SRS_VERSION):
    """Build both formats for one category; rule data is released on return."""
    rules = process_file(txt_path, skip_unsupported_types=skip_unsupported_types)
    count = sum(map(len, rules.values()))
    staged_json = staging_dir / f"{txt_path.stem}.json"
    staged_srs = staging_dir / f"{txt_path.stem}.srs"
    # Stream JSON to avoid keeping the complete text and UTF-8 byte copy in memory.
    with staged_json.open("w", encoding="utf-8", newline="\n") as destination:
        json.dump({"version": srs_version, "rules": rule_groups(rules)},
                  destination, ensure_ascii=False, indent=2)
        destination.write("\n")
    staged_srs.write_bytes(encode_srs(rules, srs_version=srs_version))
    return [
        (staged_json, output_dir / staged_json.name, count),
        (staged_srs, output_dir / staged_srs.name, count),
    ]


def convert_files(base_dir=BASE_DIR, output_dir=None, *, skip_unsupported_types=(), srs_version=SRS_VERSION):
    if srs_version not in SUPPORTED_SRS_VERSIONS:
        raise ValueError(f"unsupported SRS version: {srs_version}")
    # Materialize one-shot iterables once so every category uses the same policy.
    skip_unsupported_types = tuple(skip_unsupported_types)
    base_dir = Path(base_dir)
    output_dir = Path(output_dir) if output_dir is not None else base_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    # Validate and encode every input before publishing any output.
    # Stage files on disk so only one category and encoded output stay in memory.
    with tempfile.TemporaryDirectory(dir=output_dir, prefix=".rules-") as staging:
        staging_dir = Path(staging)
        outputs = []
        for name in RULE_NAMES:
            outputs.extend(stage_rule_set(
                base_dir / f"{name}.txt", output_dir, staging_dir,
                skip_unsupported_types=skip_unsupported_types,
                srs_version=srs_version,
            ))
        for temporary, path, count, unchanged in plan_publication(outputs):
            if unchanged:
                print(f"{path.name}: {count} rules, unchanged")
                continue
            # Each replacement is atomic; publication errors do not roll back earlier files.
            temporary.replace(path)
            print(f"{path.name}: {count} rules, updated")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule-dir", type=Path, default=BASE_DIR)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--srs-version", type=int, choices=SUPPORTED_SRS_VERSIONS, default=SRS_VERSION,
                        help=f"SRS / JSON rule-set format version (default: {SRS_VERSION}; use 1 for sing-box 1.8/1.9)")
    parser.add_argument("--skip-unsupported-type", action="append", default=[], choices=sorted(SKIPPABLE_TYPES),
                        help="explicitly omit USER-AGENT rules with a warning; other unknown types still fail")
    args = parser.parse_args()
    try:
        convert_files(
            args.rule_dir,
            args.output_dir,
            skip_unsupported_types=args.skip_unsupported_type,
            srs_version=args.srs_version,
        )
    except (OSError, ValueError) as error:
        print(f"Conversion failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
