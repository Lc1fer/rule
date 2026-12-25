"""Zero-dependency unit and SRS round-trip tests for scripts/convert_txt_to_json.py."""

import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zlib

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import convert_txt_to_json as conv  # noqa: E402


def _read_uvarint(buf, pos):
    value = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        if byte < 0x80:
            return value | (byte << shift), pos
        value |= (byte & 0x7F) << shift
        shift += 7


def _read_bytes(buf, pos):
    length, pos = _read_uvarint(buf, pos)
    return buf[pos:pos + length], pos + length


def _read_strings(buf, pos):
    count, pos = _read_uvarint(buf, pos)
    items = []
    for _ in range(count):
        raw, pos = _read_bytes(buf, pos)
        items.append(raw.decode("utf-8"))
    return items, pos


def _read_uint64_slice(buf, pos):
    count, pos = _read_uvarint(buf, pos)
    values = []
    for _ in range(count):
        values.append(int.from_bytes(buf[pos:pos + 8], "big"))
        pos += 8
    return values, pos


class _DecodedDomainMatcher:
    """Port of SagerNet/sing v0.7.0 common/domain/{set,matcher}.go for round-trip verification."""

    PREFIX_LABEL = ord("\r")
    ROOT_LABEL = ord("\n")

    def __init__(self, leaves, bitmap, labels):
        self.leaves = leaves
        self.bitmap = bitmap
        self.labels = labels
        nbits = len(bitmap) * 64
        self.bits = [(bitmap[i >> 6] >> (i & 63)) & 1 for i in range(nbits)]
        self.zeros_prefix = [0] * (nbits + 1)
        self.ones_pos = []
        for idx, bit in enumerate(self.bits):
            self.zeros_prefix[idx + 1] = self.zeros_prefix[idx] + (1 - bit)
            if bit:
                self.ones_pos.append(idx)

    def _is_leaf(self, node_id):
        return bool((self.leaves[node_id >> 6] >> (node_id & 63)) & 1)

    def match(self, hostname):
        key = hostname[::-1].encode("utf-8")
        node_id = 0
        bm_idx = 0
        for current in key:
            while True:
                if self.bits[bm_idx]:
                    return False
                next_label = self.labels[bm_idx - node_id]
                if next_label == self.PREFIX_LABEL:
                    return True
                if next_label == self.ROOT_LABEL:
                    next_node = self.zeros_prefix[bm_idx + 1]
                    if current == ord(".") and self._is_leaf(next_node):
                        return True
                if next_label == current:
                    break
                bm_idx += 1
            node_id = self.zeros_prefix[bm_idx + 1]
            bm_idx = self.ones_pos[node_id - 1] + 1
        if self._is_leaf(node_id):
            return True
        while True:
            if self.bits[bm_idx]:
                return False
            next_label = self.labels[bm_idx - node_id]
            if next_label in (self.PREFIX_LABEL, self.ROOT_LABEL):
                return True
            bm_idx += 1

    def dump(self):
        keys = []

        def dfs(node_id, bm_idx, current):
            if self._is_leaf(node_id):
                keys.append(bytes(current).decode("utf-8")[::-1])
            while True:
                if self.bits[bm_idx]:
                    return
                current.append(self.labels[bm_idx - node_id])
                next_node = self.zeros_prefix[bm_idx + 1]
                next_bm = self.ones_pos[next_node - 1] + 1
                dfs(next_node, next_bm, current)
                current.pop()
                bm_idx += 1

        dfs(0, 0, bytearray())
        domain_map = set()
        prefix_map = set()
        suffixes = set()
        for key in keys:
            if key.startswith("\r"):
                prefix_map.add(key[1:])
            elif key.startswith("\n"):
                suffixes.add(key[1:])
            else:
                domain_map.add(key)
        for prefix in prefix_map:
            if prefix.startswith(".") and prefix[1:] in domain_map:
                domain_map.remove(prefix[1:])
                suffixes.add(prefix[1:])
            else:
                suffixes.add(prefix)
        return domain_map, suffixes


def decode_srs(srs_bytes):
    assert srs_bytes[:3] == b"SRS", "invalid SRS magic"
    version = srs_bytes[3]
    payload = zlib.decompress(srs_bytes[4:])
    pos = 0
    num_rules, pos = _read_uvarint(payload, pos)
    groups = []
    for _ in range(num_rules):
        rule_type = payload[pos]
        pos += 1
        assert rule_type == conv.SRS_RULE_DEFAULT
        group = {}
        while True:
            item = payload[pos]
            pos += 1
            if item == conv.SRS_ITEM_FINAL:
                invert = payload[pos]
                pos += 1
                assert invert == 0
                break
            if item == conv.SRS_ITEM_DOMAIN:
                reserved = payload[pos]
                pos += 1
                assert reserved == 0
                leaves, pos = _read_uint64_slice(payload, pos)
                bitmap, pos = _read_uint64_slice(payload, pos)
                labels, pos = _read_bytes(payload, pos)
                matcher = _DecodedDomainMatcher(leaves, bitmap, labels)
                domains, suffixes = matcher.dump()
                group["matcher"] = matcher
                if domains:
                    group["domain"] = domains
                if suffixes:
                    group["domain_suffix"] = suffixes
            elif item == conv.SRS_ITEM_DOMAIN_KEYWORD:
                values, pos = _read_strings(payload, pos)
                group["domain_keyword"] = values
            elif item == conv.SRS_ITEM_IP_CIDR:
                ip_version = payload[pos]
                pos += 1
                assert ip_version == 1
                count = int.from_bytes(payload[pos:pos + 8], "big")
                pos += 8
                ranges = []
                for _ in range(count):
                    start_bytes, pos = _read_bytes(payload, pos)
                    end_bytes, pos = _read_bytes(payload, pos)
                    ranges.append((ipaddress.ip_address(start_bytes), ipaddress.ip_address(end_bytes)))
                group["ip_ranges"] = ranges
            elif item == conv.SRS_ITEM_PROCESS_NAME:
                values, pos = _read_strings(payload, pos)
                group["process_name"] = values
            else:
                raise AssertionError(f"unexpected SRS item tag: {item}")
        groups.append(group)
    assert pos == len(payload), f"trailing bytes in SRS payload: {len(payload) - pos}"
    return version, groups


class ParseAndProcessTests(unittest.TestCase):
    def test_parse_rule_normalizes_domains_and_preserves_process_case(self):
        self.assertEqual(conv.parse_rule("DOMAIN,Example.COM", set()), ("DOMAIN", "example.com"))
        self.assertEqual(conv.parse_rule("domain-suffix, Apple.COM", set()), ("DOMAIN-SUFFIX", "apple.com"))
        self.assertEqual(conv.parse_rule("DOMAIN-KEYWORD,OpenAI", set()), ("DOMAIN-KEYWORD", "openai"))
        self.assertEqual(conv.parse_rule("PROCESS-NAME,MyApp.exe", set()), ("PROCESS-NAME", "MyApp.exe"))
        self.assertEqual(conv.parse_rule("IP-CIDR,192.168.1.5/24,no-resolve", set()), ("IP-CIDR", "192.168.1.0/24"))
        self.assertIsNone(conv.parse_rule("GEOIP,CN,no-resolve", set()))

    def test_parse_rule_rejects_invalid_entries(self):
        invalid_lines = [
            "DOMAIN-SUFFIX,.",
            "DOMAIN-SUFFIX,...",
            "DOMAIN,bad host.com",
            "IP-CIDR,2001:db8::/32",
            "IP-CIDR6,192.168.0.0/16",
            "IP-CIDR6,fe80::1%eth0/64",
            "IP-CIDR,10.0.0.0/8,invalid-option",
            "DOMAIN,example.com,no-resolve",
            "UNKNOWN-TYPE,foo",
            "USER-AGENT,TikTok*",
        ]
        for line in invalid_lines:
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    conv.parse_rule(line, set())

    def test_process_file_deduplicates_prunes_and_collapses_cidrs(self):
        with tempfile.TemporaryDirectory() as tmp:
            txt = Path(tmp) / "sample.txt"
            txt.write_text(
                "\ufeff# header\n"
                "DOMAIN,Example.COM // comment\n"
                "DOMAIN,sub.example.com\n"
                "DOMAIN-SUFFIX,example.com\n"
                "DOMAIN-SUFFIX,nested.example.com\n"
                "DOMAIN,keep-root.test\n"
                "DOMAIN,drop-child.keep-root.test\n"
                "DOMAIN-SUFFIX,.keep-root.test\n"
                "IP-CIDR,91.108.8.0/22,no-resolve\n"
                "IP-CIDR,91.108.12.0/22,no-resolve\n"
                "IP-CIDR6,2001:b28:f23c::/48,no-resolve\n"
                "IP-CIDR6,2001:b28:f23d::/48,no-resolve\n"
                "GEOIP,NETFLIX,no-resolve\n"
                "USER-AGENT,SpeedTest*\n"
                "PROCESS-NAME,ms-teams.exe\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                conv.process_file(txt)

            rules = conv.process_file(txt, skip_unsupported_types=("USER-AGENT",))
            self.assertEqual(rules, {
                "domain": ["keep-root.test"],
                "domain_suffix": ["example.com", ".keep-root.test"],
                "ip_cidr": ["91.108.8.0/21", "2001:b28:f23c::/47"],
                "process_name": ["ms-teams.exe"],
            })


class SrsRoundTripTests(unittest.TestCase):
    def test_srs_v1_and_v2_round_trip_and_matching_semantics(self):
        rules = {
            "domain": ["exact.test", "例え.jp"],
            "domain_suffix": ["root.test", ".subonly.test"],
            "domain_keyword": ["openai"],
            "ip_cidr": ["10.0.0.0/8", "10.0.1.0/24", "2001:db8::/32"],
            "process_name": ["ms-teams.exe"],
        }
        for version in conv.SUPPORTED_SRS_VERSIONS:
            with self.subTest(srs_version=version):
                raw = conv.encode_srs(rules, srs_version=version)
                decoded_ver, groups = decode_srs(raw)
                self.assertEqual(decoded_ver, version)
                self.assertEqual(len(groups), 2)

                net_group, proc_group = groups
                self.assertEqual(net_group["domain"], {"exact.test", "例え.jp"})
                self.assertEqual(net_group["domain_suffix"], {"root.test", ".subonly.test"})
                self.assertEqual(net_group["domain_keyword"], ["openai"])
                self.assertEqual(
                    net_group["ip_ranges"],
                    [
                        (ipaddress.IPv4Address("10.0.0.0"), ipaddress.IPv4Address("10.255.255.255")),
                        (ipaddress.IPv6Address("2001:db8::"), ipaddress.IPv6Address("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")),
                    ],
                )
                self.assertEqual(proc_group, {"process_name": ["ms-teams.exe"]})

                matcher = net_group["matcher"]
                self.assertTrue(matcher.match("exact.test"))
                self.assertFalse(matcher.match("a.exact.test"))
                self.assertTrue(matcher.match("root.test"))
                self.assertTrue(matcher.match("a.b.root.test"))
                self.assertFalse(matcher.match("notroot.test"))
                self.assertFalse(matcher.match("subonly.test"))
                self.assertTrue(matcher.match("child.subonly.test"))
                self.assertTrue(matcher.match("a.b.subonly.test"))
                self.assertTrue(matcher.match("例え.jp"))

        # Combining exact domain + leading-dot suffix matches both root and subdomains and folds in Dump().
        for version in conv.SUPPORTED_SRS_VERSIONS:
            raw = conv.encode_srs(
                {"domain": ["folded.test"], "domain_suffix": [".folded.test"]},
                srs_version=version,
            )
            _, groups = decode_srs(raw)
            self.assertNotIn("domain", groups[0])
            self.assertEqual(groups[0]["domain_suffix"], {"folded.test"})
            matcher = groups[0]["matcher"]
            self.assertTrue(matcher.match("folded.test"))
            self.assertTrue(matcher.match("sub.folded.test"))

    def test_srs_v2_is_more_compact_than_v1_for_repo_rules(self):
        rules = conv.process_file(REPO_ROOT / "reject.txt")
        v1 = conv.encode_srs(rules, srs_version=1)
        v2 = conv.encode_srs(rules, srs_version=2)
        self.assertLess(len(v2), len(v1))


class PublicationAndRepoTests(unittest.TestCase):
    def test_convert_repo_rules_round_trip_and_idempotency(self):
        for version in conv.SUPPORTED_SRS_VERSIONS:
            with self.subTest(srs_version=version), tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp)
                conv.convert_files(
                    REPO_ROOT,
                    out_dir,
                    skip_unsupported_types=("USER-AGENT",),
                    srs_version=version,
                )
                # Second run must be idempotent.
                conv.convert_files(
                    REPO_ROOT,
                    out_dir,
                    skip_unsupported_types=("USER-AGENT",),
                    srs_version=version,
                )
                for name in conv.RULE_NAMES:
                    json_path = out_dir / f"{name}.json"
                    srs_path = out_dir / f"{name}.srs"
                    self.assertTrue(json_path.is_file() and json_path.stat().st_size > 0)
                    self.assertTrue(srs_path.is_file() and srs_path.stat().st_size > 0)
                    data = json.loads(json_path.read_text(encoding="utf-8"))
                    self.assertEqual(data["version"], version)
                    decoded_ver, groups = decode_srs(srs_path.read_bytes())
                    self.assertEqual(decoded_ver, version)
                    self.assertEqual(len(groups), len(data["rules"]))
                    for expected_group, decoded_group in zip(data["rules"], groups):
                        if "domain" in expected_group or "domain_suffix" in expected_group:
                            self.assertEqual(decoded_group.get("domain", set()), set(expected_group.get("domain", [])))
                            self.assertEqual(
                                decoded_group.get("domain_suffix", set()),
                                set(expected_group.get("domain_suffix", [])),
                            )
                        if "domain_keyword" in expected_group:
                            self.assertEqual(decoded_group["domain_keyword"], expected_group["domain_keyword"])
                        if "process_name" in expected_group:
                            self.assertEqual(decoded_group["process_name"], expected_group["process_name"])

    def test_symlink_is_replaced_without_touching_target_and_dir_target_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            out_dir.mkdir()
            target = root / "external.json"
            target.write_text("DO NOT MODIFY", encoding="utf-8")
            link = out_dir / "us.json"
            link.symlink_to(target)

            conv.convert_files(REPO_ROOT, out_dir, skip_unsupported_types=("USER-AGENT",))
            self.assertFalse(link.is_symlink())
            self.assertEqual(target.read_text(encoding="utf-8"), "DO NOT MODIFY")

            # Directory target must fail before publishing any file.
            bad_out = root / "bad_out"
            (bad_out / "us.json").mkdir(parents=True)
            with self.assertRaises(IsADirectoryError):
                conv.convert_files(REPO_ROOT, bad_out, skip_unsupported_types=("USER-AGENT",))
            self.assertFalse((bad_out / "direct.json").exists())


if __name__ == "__main__":
    unittest.main()
