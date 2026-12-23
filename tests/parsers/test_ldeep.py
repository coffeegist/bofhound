"""ldeep JSON parser: record framing, value conversion and parity with the ldapsearch BOF."""
import base64
import json
import logging
import os

import pytest
from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR

from bofhound.ad import ADDS
from bofhound.ad.helpers import PropertiesLevel
from bofhound.cache import ObjectCache
from bofhound.parsers import LdeepParser, ParserType, ParsingPipelineFactory
from bofhound.parsers.data_sources import FileDataSource
from tests.test_data import TEST_DATA_DIR

LDEEP_DIR = os.path.join(TEST_DATA_DIR, "ldeep_logs")
# windomain_*.json was rendered by ldeep's formatters from these objects
BOF_LOG = os.path.join(TEST_DATA_DIR, "ldapsearchbof_logs", "beacon_2052.log")


def ldeep_dump(*records):
    """Lay records out exactly as ldeep's __display_json does"""
    return '[' + ',\n'.join(json.dumps(r, sort_keys=True, indent=2) for r in records) + ']\n'


def parse(text):
    parser = LdeepParser()
    for line in text.splitlines():
        parser.process_line(line)
    return parser.get_results()


def parse_directory(path, num_workers=1):
    pipeline = ParsingPipelineFactory.create_pipeline(ParserType.LDEEP)
    data_source = FileDataSource(str(path), ("*.json", "*.lst"))
    return pipeline.process_data_source(data_source, num_workers=num_workers).get_ldap_objects()


def aces(b64_sd):
    """Comparable view of a security descriptor, independent of its layout"""
    sd = SR_SECURITY_DESCRIPTOR(data=base64.b64decode(b64_sd))
    entries = [ace.getData() for ace in sd['Dacl'].aces]
    return sd['OwnerSid'].formatCanonical(), sd['GroupSid'].formatCanonical(), entries


@pytest.fixture(scope="module")
def bof_objects():
    pipeline = ParsingPipelineFactory.create_pipeline(ParserType.LdapsearchBof)
    objects = pipeline.process_file(BOF_LOG).get_ldap_objects()
    return {o['distinguishedname']: o for o in objects if 'distinguishedname' in o}


@pytest.fixture(scope="module")
def ldeep_objects():
    return {o['distinguishedname']: o for o in parse_directory(LDEEP_DIR)}


def test_fixture_parses_json_and_lst(ldeep_objects):
    # 11 objects from the _all.json, 10 schema entries from the _schema.lst
    assert len(ldeep_objects) == 21
    assert sum('schemaidguid' in o for o in ldeep_objects.values()) == 10


def test_security_descriptors_match_ldapsearch_bof(bof_objects, ldeep_objects):
    compared = 0
    for dn, obj in ldeep_objects.items():
        if 'ntsecuritydescriptor' not in obj:
            continue
        assert aces(obj['ntsecuritydescriptor']) == aces(bof_objects[dn]['ntsecuritydescriptor'])
        compared += 1
    assert compared == 11


@pytest.mark.parametrize('attribute', [
    'useraccountcontrol', 'samaccounttype', 'grouptype', 'objectsid', 'objectclass',
    'member', 'memberof', 'whencreated', 'serviceprincipalname', 'msds-supportedencryptiontypes',
    'pwdproperties', 'admincount', 'primarygroupid', 'gplink', 'ms-mcs-admpwd', 'logonhours',
])
def test_attributes_match_ldapsearch_bof(bof_objects, ldeep_objects, attribute):
    compared = 0
    for dn, obj in ldeep_objects.items():
        if dn not in bof_objects or attribute not in bof_objects[dn]:
            continue
        assert obj.get(attribute) == bof_objects[dn][attribute], dn
        compared += 1
    assert compared


def test_guids_and_filetimes_match_ldapsearch_bof(bof_objects, ldeep_objects):
    user = ldeep_objects['CN=lowly lowly,CN=Users,DC=windomain,DC=local']
    bof_user = bof_objects['CN=lowly lowly,CN=Users,DC=windomain,DC=local']
    assert user['objectguid'] == bof_user['objectguid']
    assert user['accountexpires'] == bof_user['accountexpires'] == '9223372036854775807'
    assert user['badpasswordtime'] == bof_user['badpasswordtime'] == '0'
    # ldap3 converts FILETIMEs through a float, sub-microsecond precision is lost
    for attribute in ('pwdlastset', 'lastlogon', 'lastlogontimestamp'):
        assert abs(int(user[attribute]) - int(bof_user[attribute])) < 10


def test_export_matches_ldapsearch_bof(bof_objects, ldeep_objects):
    def export(objects):
        adds = ADDS()
        adds.import_objects(objects)
        adds.process(num_workers=1)
        exported = {}
        for item in adds.users + adds.groups + adds.computers + adds.domains + adds.ous + adds.gpos:
            data = item.to_json(PropertiesLevel.All)
            data['Aces'] = sorted(json.dumps(ace, sort_keys=True) for ace in data.get('Aces', []))
            # FILETIME precision, and the same SD laid out differently
            for prop in ('lastlogon', 'lastlogontimestamp', 'pwdlastset', 'creationtime',
                         'ms-mcs-admpwdexpirationtime', 'ntsecuritydescriptor'):
                data['Properties'].pop(prop, None)
            exported[data['ObjectIdentifier']] = data
        return exported

    bof_subset = [bof_objects[dn] for dn in ldeep_objects if dn in bof_objects]
    pipeline = ParsingPipelineFactory.create_pipeline(ParserType.LdapsearchBof)
    schemas = [o for o in pipeline.process_file(BOF_LOG).get_ldap_objects()
               if 'distinguishedname' not in o and o['name'] in
               {s['name'] for s in ldeep_objects.values() if 'schemaidguid' in s}]

    expected = export(bof_subset + schemas)
    actual = export(list(ldeep_objects.values()))
    assert len(expected) >= 10
    assert actual == expected
    assert any(item['Aces'] for item in actual.values())


def test_parallel_matches_sequential():
    assert parse_directory(LDEEP_DIR, num_workers=2) == parse_directory(LDEEP_DIR, num_workers=1)


def test_ignores_text_output_and_entries_without_dn():
    # 'ldeep ldap ... gpo' and server_info output that ends up next to the JSON dumps
    text = (
        "{31B2F340-016D-11D2-945F-00C04FB984F9}: Default Domain Policy\n"
        + ldeep_dump({"raw": {"defaultNamingContext": ["DC=example,DC=local"]}})
        + "alice\nbob (group)\n"
        + ldeep_dump({"dn": "CN=alice,DC=example,DC=local", "sAMAccountName": "alice"})
    )
    objects = parse(text)
    assert objects == [{
        'samaccountname': 'alice',
        'distinguishedname': 'CN=alice,DC=example,DC=local',
    }]


def test_truncated_dump_keeps_complete_records(tmp_path):
    dump = ldeep_dump(
        {"dn": "CN=alice,DC=example,DC=local", "name": "alice"},
        {"dn": "CN=bob,DC=example,DC=local", "name": "bob"},
    )
    (tmp_path / "a_users_all.json").write_text(dump[:dump.index('"name": "bob"')])
    os.utime(tmp_path / "a_users_all.json", (1, 1))
    (tmp_path / "b_groups.json").write_text(ldeep_dump({"dn": "CN=g,DC=example,DC=local"}))

    names = [o['distinguishedname'] for o in parse_directory(tmp_path)]
    assert names == ['CN=alice,DC=example,DC=local', 'CN=g,DC=example,DC=local']


def test_flag_and_type_conversion():
    [obj] = parse(ldeep_dump({
        "dn": "CN=x,DC=example,DC=local",
        "userAccountControl": "ACCOUNTDISABLE | NORMAL_ACCOUNT | 0x8000000 (Unknown)",
        "groupType": "GLOBAL_GROUP | SECURITY_ENABLED",
        "sAMAccountType": "SAM_MACHINE_ACCOUNT",
        "trustAttributes": "FOREST_TRANSITIVE | WITHIN_FOREST",
        "msDS-SupportedEncryptionTypes": "RC4-HMAC | AES256-CTS-HMAC-SHA1-96",
        "objectGUID": "{7de54e71-0cbd-42f1-8cef-0d338f3b8fd7}",
        "isCriticalSystemObject": True,
        "flags": 2,
        "whenCreated": "2022-02-04T03:38:44+00:00",
        "dSCorePropagationData": ["2022-02-04T03:38:44+00:00", "1601-01-01T00:00:00+00:00"],
        "pwdLastSet": "2022-02-04T03:38:44.159737+00:00",
        "accountExpires": "9999-12-31T23:59:59.999999+00:00",
        "sIDHistory": ["S-1-5-21-111-222-333-4444"],
        "description": None,
    }))
    assert obj['useraccountcontrol'] == str(0x2 | 0x200 | 0x8000000)
    assert obj['grouptype'] == '-2147483646'
    assert obj['samaccounttype'] == '805306369'
    assert obj['trustattributes'] == '40'
    assert obj['msds-supportedencryptiontypes'] == '20'
    assert obj['objectguid'] == '7de54e71-0cbd-42f1-8cef-0d338f3b8fd7'
    assert obj['iscriticalsystemobject'] == 'TRUE'
    assert obj['flags'] == '2'
    assert obj['whencreated'] == '20220204033844.0Z'
    assert obj['dscorepropagationdata'] == '20220204033844.0Z, 16010101000000.0Z'
    assert obj['pwdlastset'] == '132884195241597370'
    assert obj['accountexpires'] == '9223372036854775807'
    assert obj['sidhistory'] == [bytes.fromhex(
        '0105000000000005150000006f000000de0000004d0100005c110000')]
    assert 'description' not in obj


def test_trust_reaches_export():
    [obj] = parse(ldeep_dump({
        "dn": "CN=other.local,CN=System,DC=example,DC=local",
        "objectClass": ["top", "leaf", "trustedDomain"],
        "objectGUID": "{0b7fb422-3609-4587-8c2e-94b10f67d1bf}",
        "securityIdentifier": "S-1-5-21-111-222-333",
        "trustAttributes": "FOREST_TRANSITIVE",
        "trustDirection": 3,
        "trustPartner": "other.local",
        "trustType": 2,
    }))
    adds = ADDS()
    adds.import_objects([obj])
    assert len(adds.trusts) == 1
    assert adds.trusts[0].TrustProperties['TargetDomainSid'] == 'S-1-5-21-111-222-333'
    assert adds.trusts[0].TrustProperties['TrustDirection'] == 'Bidirectional'


def test_timestamp_like_text_is_preserved():
    timestamp = '2022-02-04T03:38:44+00:00'
    [obj] = parse(ldeep_dump({
        'dn': 'CN=x,DC=example,DC=local',
        'description': timestamp,
        'name': timestamp,
        'whenChanged': timestamp,
    }))
    assert obj['description'] == timestamp
    assert obj['name'] == timestamp
    assert obj['whenchanged'] == '20220204033844.0Z'


def test_dns_records_resolve():
    [obj] = parse(ldeep_dump({
        "dn": "DC=web,DC=example.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=local",
        "name": "web",
        "objectClass": ["top", "dnsNode"],
        "dnsRecord": ["A 10.0.0.5", "AAAA fe80::1", "NS dc.example.local", ""],
    }))
    adds = ADDS()
    adds.import_objects([obj])
    assert adds.DNSNODE_MAP == {'web.example.local': {'10.0.0.5', 'fe80::1'}}


def test_formatted_security_descriptor_is_dropped(caplog):
    # 'ldeep ldap -s ... users -v' replaces raw values with names
    formatted = {"Control": "DACL_PRESENT | SELF_RELATIVE", "Owner SID": "Domain Admins",
                 "Group SID": "Domain Admins", "Revision": 1,
                 "DACL": {"ACEs": [{"Type": "Access Allowed", "SID": "Everyone"}]}}
    # the bofhound logger doesn't propagate to root, so attach caplog's handler directly
    bofhound_logger = logging.getLogger("bofhound")
    bofhound_logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.WARNING, logger="bofhound"):
            [obj] = parse(ldeep_dump({"dn": "CN=x,DC=example,DC=local", "nTSecurityDescriptor": formatted}))
    finally:
        bofhound_logger.removeHandler(caplog.handler)
    assert 'ntsecuritydescriptor' not in obj
    assert "ldeep --security_desc ldap ... all" in caplog.text


def test_sid_history_survives_cache(tmp_path):
    [obj] = parse(ldeep_dump({
        "dn": "CN=alice,DC=example,DC=local",
        "objectSid": "S-1-5-21-444-555-666-1001",
        "sAMAccountType": "SAM_NORMAL_USER_ACCOUNT",
        "sIDHistory": ["S-1-5-21-111-222-333-4444"],
    }))
    cache_path = str(tmp_path / 'cache.db')
    with ObjectCache(cache_path) as cache:
        for raw in cache.merge_ldap_objects([obj]):
            cache.store_object(raw)
        cache.commit()
    with ObjectCache(cache_path) as cache:
        objects = cache.merge_ldap_objects([])

    adds = ADDS()
    adds.import_objects(objects)
    exported = adds.users[0].to_json(PropertiesLevel.Standard)
    assert exported['Properties']['sidhistory'] == ['S-1-5-21-111-222-333-4444']
