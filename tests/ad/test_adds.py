import base64
import struct

import pytest
from bofhound.ad import ADDS
from bofhound.ad.models import BloodHoundObject, BloodHoundUser, BloodHoundComputer
from tests.test_data import (
    testdata_ldapsearchbof_beacon_257_objects, ldapsearchbof_minimal_ou_gplink_results
)

@pytest.fixture
def raw_user():
    yield {
        'objectclass': 'top, person, organizationalPerson, user',
        'cn': 'Administrator',
        'distinguishedname': 'CN=Administrator,CN=Users,DC=test,DC=lab',
        'memberof': 'CN=Group Policy Creator Owners,CN=Users,DC=test,DC=lab, CN=Domain Admins,CN=Users,DC=test,DC=lab, CN=Enterprise Admins,CN=Users,DC=test,DC=lab, CN=Schema Admins,CN=Users,DC=test,DC=lab, CN=Administrators,CN=Builtin,DC=test,DC=lab',
        'ntsecuritydescriptor': 'AQAEnIgEAACkBAAAAAAAABQAAAAEAHQEGAAAAAUAPAAQAAAAAwAAAABCFkzAINARp2gAqgBuBSkUzChINxS8RZsHrW8BXl8oAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAABCFkzAINARp2gAqgBuBSm6epa/5g3QEaKFAKoAMEniAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAABAgIF+ledARkCAAwE/C1M8UzChINxS8RZsHrW8BXl8oAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAABAgIF+ledARkCAAwE/C1M+6epa/5g3QEaKFAKoAMEniAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAEDCCrypedARkCAAwE/C1M8UzChINxS8RZsHrW8BXl8oAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAEDCCrypedARkCAAwE/C1M+6epa/5g3QEaKFAKoAMEniAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAEIvulmiedARkCAAwE/C088UzChINxS8RZsHrW8BXl8oAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAEIvulmiedARkCAAwE/C08+6epa/5g3QEaKFAKoAMEniAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAPiIcAPhCtIRtCIAoMlo+TkUzChINxS8RZsHrW8BXl8oAQIAAAAAAAUgAAAAKgIAAAUAPAAQAAAAAwAAAPiIcAPhCtIRtCIAoMlo+Tm6epa/5g3QEaKFAKoAMEniAQIAAAAAAAUgAAAAKgIAAAUAOAAwAAAAAQAAAH96lr/mDdARooUAqgAwSeIBBQAAAAAABRUAAAB/ivvSK592RVonQNMFAgAABQAsABAAAAABAAAAHbGpRq5gWkC36P+KWNRW0gECAAAAAAAFIAAAADACAAAFACwAMAAAAAEAAAAcmrZtIpTREa69AAD4A2fBAQIAAAAAAAUgAAAAMQIAAAUALAAwAAAAAQAAAGK8BVjJvShEpeKFag9MGF4BAgAAAAAABSAAAAAxAgAABQAsAJQAAgACAAAAFMwoSDcUvEWbB61vAV5fKAECAAAAAAAFIAAAACoCAAAFACwAlAACAAIAAAC6epa/5g3QEaKFAKoAMEniAQIAAAAAAAUgAAAAKgIAAAUAKAAAAQAAAQAAAFMacqsvHtARmBkAqgBAUpsBAQAAAAAAAQAAAAAFACgAAAEAAAEAAABTGnKrLx7QEZgZAKoAQFKbAQEAAAAAAAUKAAAABQIoADABAAABAAAA3kfmkW/ZcEuVV9Y/9PPM2AEBAAAAAAAFCgAAAAAAJAC/AQ4AAQUAAAAAAAUVAAAAf4r70iufdkVaJ0DTAAIAAAAAJAC/AQ4AAQUAAAAAAAUVAAAAf4r70iufdkVaJ0DTBwIAAAAAGAC/AQ8AAQIAAAAAAAUgAAAAIAIAAAAAFACUAAIAAQEAAAAAAAULAAAAAAAUAP8BDwABAQAAAAAABRIAAAABBQAAAAAABRUAAAB/ivvSK592RVonQNMAAgAAAQUAAAAAAAUVAAAAf4r70iufdkVaJ0DTAAIAAA==',
        'name': 'Administrator',
        'objectguid': '7b79190e-285c-40fc-8300-0584b3ee974b',
        'primarygroupid': '513',
        'objectsid': 'S-1-5-21-3539700351-1165401899-3544196954-500',
        'samaccountname': 'Administrator',
        'samaccounttype': '805306368',
        'objectcategory': 'CN=Person,CN=Schema,CN=Configuration,DC=test,DC=lab'
    }


@pytest.fixture
def raw_trust():
    yield {
        'cn': 'child.windomain.local',
        'distinguishedname': 'CN=child.windomain.local,CN=System,DC=windomain,DC=local',
        'flatname': 'CHILD',
        'instancetype': '4',
        'name': 'child.windomain.local',
        'objectcategory': 'CN=Trusted-Domain,CN=Schema,CN=Configuration,DC=windomain,DC=local',
        'objectclass': 'top, leaf, trustedDomain',
        'objectguid': 'ccb3617a-af7a-4671-8c1d-aadbab087df1',
        'trustattributes': '32',
        'trustdirection': '3',
        'trustpartner': 'child.windomain.local',
        'trustposixfffset': '-2147483648',
        'trusttype': '2',
        'securityidentifier': 'S-1-5-21-3539700351-1165401899-3544196955',
    }


@pytest.fixture
def raw_domain():
    yield {
        'creationtime': '132979682115640324',
        'dc': 'windomain',
        'distinguishedname': 'DC=windomain,DC=local',
        'forcelogoff': '-9223372036854775808',
        'gplink': '[LDAP://cn={F08300B1-8BFF-4866-8524-14C03B50D991},cn=policies,cn=system,DC=windomain,DC=local;0][LDAP://cn={79081BF9-A672-4475-A982-D622CC600A49},cn=policies,cn=system,DC=windomain,DC=local;0][LDAP://CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=windomain,DC=local;0]',
        'instancetype': '5',
        'lockoutobservationwindow': '-18000000000',
        'lockoutduration': '-18000000000',
        'lockoutthreshold': '0',
        'masteredBy': 'CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=windomain,DC=local',
        'name': 'windomain',
        'nextrid': '1000',
        'objectcategory': 'CN=Domain-DNS,CN=Schema,CN=Configuration,DC=windomain,DC=local',
        'objectclass': 'top, domain, domainDNS',
        'objectguid': '2825688f-74fd-460c-8b32-6b95b149f6ae',
        'objectsid': 'S-1-5-21-3539700351-1165401899-3544196954',
        'otherwellknownobjects': 'B:32:683A24E2E8164BD3AF86AC3C2CF3F981:CN=Keys,DC=windomain,DC=local, B:32:1EB93889E40C45DF9F0C64D23BBB6237:CN=Managed Service Accounts,DC=windomain,DC=local',
        'pwdhistorylength': '24',
        'pwdproperties': '1',
        'ridmanagerreference': 'CN=RID Manager$,CN=System,DC=windomain,DC=local',
        'serverstate': '1',
        'subrefs': 'DC=ForestDnsZones,DC=windomain,DC=local, DC=DomainDnsZones,DC=windomain,DC=local, CN=Configuration,DC=windomain,DC=local',
        'systemflags': '-1946157056',
        'wellknownobjects': 'B:32:6227F0AF1FC2410D8E3BB10615BB5B0F:CN=NTDS Quotas,DC=windomain,DC=local, B:32:F4BE92A4C777485E878E9421D53087DB:CN=Microsoft,CN=Program Data,DC=windomain,DC=local, B:32:09460C08AE1E4A4EA0F64AEE7DAA1E5A:CN=Program Data,DC=windomain,DC=local, B:32:22B70C67D56E4EFB91E9300FCA3DC1AA:CN=ForeignSecurityPrincipals,DC=windomain,DC=local, B:32:18E2EA80684F11D2B9AA00C04F79F805:CN=Deleted Objects,DC=windomain,DC=local, B:32:2FBAC1870ADE11D297C400C04FD8D5CD:CN=Infrastructure,DC=windomain,DC=local, B:32:AB8153B7768811D1ADED00C04FD8D5CD:CN=LostAndFound,DC=windomain,DC=local, B:32:AB1D30F3768811D1ADED00C04FD8D5CD:CN=System,DC=windomain,DC=local, B:32:A361B2FFFFD211D1AA4B00C04FD7D83A:OU=Domain Controllers,DC=windomain,DC=local, B:32:AA312825768811D1ADED00C04FD8D5CD:CN=Computers,DC=windomain,DC=local, B:32:A9D1CA15768811D1ADED00C04FD8D5CD:CN=Users,DC=windomain,DC=local'
    }


@pytest.fixture
def raw_crossref():
    yield {
        "cn": "REDANIA",
        "dcsorepropagationdata": "16010101000000.0Z",
        "distinguishedname": "CN=REDANIA,CN=Partitions,CN=Configuration,DC=redania,DC=local",
        "dnsroot": "redania.local",
        "instancetype": "4",
        "msds-behavior-version": "7",
        "ncname": "DC=redania,DC=local",
        "netbiosname": "REDANIA",
        "ntmixeddomain": "0",
        "name": "REDANIA",
        "objectcategory": "CN=Cross-Ref,CN=Schema,CN=Configuration,DC=redania,DC=local",
        "objectclass": "top, crossRef",
        "objectguid": "f66cd454-5cf0-41c2-83c4-743ce81fb33e",
        "showinadvancedviewonly": "True",
        "systemflags": "3",
        "usnchanged": "12565",
        "usncreated": "4118",
        "whenchanged": "20230214042300.0Z",
        "whencreated": "20230214042103.0Z",
    }


def test_import_objects_singleSchema():
    adds = ADDS()
    adds.import_objects([{ADDS.AT_SCHEMAIDGUID: 'ABWwRRnE0RG7yQCAx2ZwwA==', ADDS.AT_NAME: 'ANR'}])

    assert len(adds.schemas) == 1


def test_import_objects_singleSchema_ldif():
    adds = ADDS()
    adds.import_objects([{ADDS.AT_SCHEMAIDGUID: '45b01500-c419-11d1-bbc9-0080c76670c0', ADDS.AT_NAME: 'ANR'}])

    assert len(adds.schemas) == 1


def test_import_objects_noAccountType(raw_user):
    adds = ADDS()
    raw_user.pop(ADDS.AT_SAMACCOUNTTYPE)

    adds.import_objects([raw_user])

    assert (len(adds.users) == len(adds.computers) == len(adds.groups) \
            == len(adds.trustaccounts) == len(adds.domains) == 0) \
            and len(adds.unknown_objects) == 1


def test_import_objects_expectedValuesFromStandardDataSet(testdata_ldapsearchbof_beacon_257_objects):
    adds = ADDS()
    adds.import_objects(testdata_ldapsearchbof_beacon_257_objects)

    assert len(adds.SID_MAP) == 92
    assert len(adds.DN_MAP) == 92
    assert len(adds.DOMAIN_MAP) == 1
    assert len(adds.users) == 5
    assert len(adds.computers) == 4
    assert len(adds.groups) == 53
    assert len(adds.domains) == 1
    assert len(adds.schemas) == 0
    assert len(adds.trustaccounts) == 0
    assert len(adds.ous) == 1
    assert len(adds.gpos) == 4
    assert len(adds.containers) == 24
    assert len(adds.DNSNODE_MAP) == 0 # 14 dnsNode objects exist, but are tossed due to missing dnsRecond attr
    assert len(adds.unknown_objects) == 22


def test_import_objects_MinimalObject(raw_user):
    expected_sid = 'S-1-5-21-3539700351-1165401899-3544196954-500'
    expected_dn = 'CN=ADMINISTRATOR,CN=USERS,DC=TEST,DC=LAB'

    adds = ADDS()
    adds.import_objects([raw_user])

    sid_map_object = adds.SID_MAP[expected_sid]
    dn_map_object = adds.DN_MAP[expected_dn]

    assert len(adds.SID_MAP) == 1
    assert sid_map_object.Properties[ADDS.AT_DISTINGUISHEDNAME] == expected_dn
    assert dn_map_object.ObjectIdentifier == expected_sid


def test_import_objects_DuplicateObject(raw_user):
    expected_sid = 'S-1-5-21-3539700351-1165401899-3544196954-500'
    expected_dn = 'CN=ADMINISTRATOR,CN=USERS,DC=TEST,DC=LAB'

    adds = ADDS()
    adds.import_objects([raw_user, raw_user])

    sid_map_object = adds.SID_MAP[expected_sid]
    dn_map_object = adds.DN_MAP[expected_dn]

    assert len(adds.SID_MAP) == 1
    assert sid_map_object.Properties[ADDS.AT_DISTINGUISHEDNAME] == expected_dn
    assert dn_map_object.ObjectIdentifier == expected_sid


def test_import_unique_trust(raw_trust, raw_domain):
    expected_domain_count = 1
    expected_trust_count = 1

    adds = ADDS()

    adds = ADDS()
    adds.import_objects([raw_domain, raw_trust])
    adds.process()

    assert len(adds.domains) == expected_domain_count
    assert len(adds.domains[0].Trusts) == expected_trust_count


def test_import_duplicate_trust(raw_trust, raw_domain):
    expected_domain_count = 1
    expected_trust_count = 1

    adds = ADDS()

    adds = ADDS()
    adds.import_objects([raw_domain, raw_trust, raw_trust])
    adds.process()

    assert len(adds.domains) == expected_domain_count
    assert len(adds.domains[0].Trusts) == expected_trust_count


def test_import_unique_crossref(raw_crossref):
    expected_crossref_count = 1

    adds = ADDS()

    adds = ADDS()
    adds.import_objects([raw_crossref])

    assert len(adds.CROSSREF_MAP) == expected_crossref_count


def test_import_duplicate_crossref(raw_crossref):
    expected_crossref_count = 1

    adds = ADDS()

    adds = ADDS()
    adds.import_objects([raw_crossref, raw_crossref])

    assert len(adds.CROSSREF_MAP) == expected_crossref_count

def test_import_gplink_parsing(ldapsearchbof_minimal_ou_gplink_results):
    adds = ADDS()
    adds.import_objects(ldapsearchbof_minimal_ou_gplink_results.get_ldap_objects())
    adds.process()

    assert len(adds.ous) == 1
    ou = adds.ous[0]
    assert len(ou.GPLinks) == 1
    assert ou.GPLinks[0][0] == 'CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=POLICIES,CN=SYSTEM,DC=EZ,DC=LAB'.upper()
    assert ou.GPLinks[0][1] == '0'


@pytest.mark.parametrize('guid', [None, '', 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'])
def test_unknown_parent_requires_identifier(guid):
    adds = ADDS()
    parent = {
        'distinguishedname': 'CN=Parent,DC=example,DC=test',
        'objectclass': 'top, container',
    }
    if guid is not None:
        parent['objectguid'] = guid
    adds.unknown_objects = [parent]
    child = BloodHoundUser({
        'distinguishedname': 'CN=Child,CN=Parent,DC=example,DC=test',
    })

    adds.calculate_contained(child)

    assert child.ContainedBy == (
        {'ObjectIdentifier': guid.upper(), 'ObjectType': 'Container'} if guid else {}
    )


@pytest.mark.parametrize('current_host', [False, True])
def test_ca_host_resolves_from_external_cache_without_exporting_context(tmp_path, current_host):
    from bofhound.cache import ObjectCache
    from bofhound.ad.models import BloodHoundEnterpriseCA
    hostname = 'ca.example.test'
    prior_sid = 'S-1-5-21-111-222-333-1001'
    current_sid = 'S-1-5-21-111-222-333-1002'
    raw = {
        'samaccounttype': '805306369', 'objectsid': prior_sid,
        'distinguishedname': 'CN=CAHOST,DC=example,DC=test',
        'dnshostname': hostname,
    }
    with ObjectCache(str(tmp_path / 'context.db')) as cache:
        cache.store_object(raw)
        adds = ADDS()
        adds.load_context_from_cache(cache)
    assert adds.computers == []
    if current_host:
        adds.import_objects([{**raw, 'objectsid': current_sid}])
    ca = BloodHoundEnterpriseCA({
        'distinguishedname': 'CN=CA,DC=example,DC=test',
        'dnshostname': hostname.upper(),
    })
    adds.resolve_hosting_computer(ca)
    assert ca.HostingComputer == (current_sid if current_host else prior_sid)
    assert len(adds.computers) == int(current_host)


def gmsa_descriptor(*aces):
    """Build membership descriptors with explicit ACE type, flags and access mask."""
    from impacket.ldap.ldaptypes import LDAP_SID

    sid = LDAP_SID()
    sid.fromCanonical('S-1-5-21-111-222-333-1001')
    entries = []
    for ace_type, flags, mask in aces:
        body = struct.pack('<I', mask)
        if ace_type == 5:
            body += struct.pack('<I', 0)
        body += sid.getData()
        entries.append(struct.pack('<BBH', ace_type, flags, 4 + len(body)) + body)
    acl = b''.join(entries)
    acl = struct.pack('<BBHHH', 4, 0, 8 + len(acl), len(entries), 0) + acl
    return base64.b64encode(struct.pack('<BBHIIII', 1, 0, 0x8004, 0, 0, 0, 20) + acl).decode()


@pytest.mark.parametrize('ace_type,flags,mask,expected', [
    (0, 0, 0x10, True),       # Read property
    (5, 0, 0x10, True),       # Unrestricted object ACE
    (0, 0, 0xF01FF, True),    # Mapped GenericAll
    (0, 0, 0x20094, True),    # Mapped GenericRead
    (0, 0, 0, False),
    (0, 0, 0x20, False),      # Write property
    (0, 0, 0x20000, False),   # Read security descriptor
    (0, 8, 0x10, False),      # Inherit only
    (5, 8, 0x10, False),
    (0, 16, 0x10, True),      # Inherited read property
    (1, 0, 0x10, False),      # Deny ACE never grants access
])
def test_gmsa_membership_respects_permissions(raw_user, ace_type, flags, mask, expected):
    raw_user['msds-groupmsamembership'] = gmsa_descriptor((ace_type, flags, mask))
    adds = ADDS()
    adds.import_objects([raw_user])
    user = adds.users[0]

    assert adds.parse_gmsa_membership(user) == int(expected)
    edges = [ace for ace in user.Aces if ace['RightName'] == 'ReadGMSAPassword']
    assert len(edges) == int(expected)
    if expected:
        assert edges[0]['IsInherited'] == bool(flags & 16)


@pytest.mark.parametrize('descriptor', [
    'not base64!', base64.b64encode(b'truncated').decode(),
    base64.b64encode(struct.pack('<BBHIIII', 1, 0, 0x8000, 0, 0, 0, 0)).decode(),
    gmsa_descriptor(),
])
def test_gmsa_membership_handles_invalid_or_empty_descriptors(raw_user, descriptor):
    raw_user['msds-groupmsamembership'] = descriptor
    adds = ADDS()
    adds.import_objects([raw_user])
    user = adds.users[0]
    assert adds.parse_gmsa_membership(user) == 0
    assert user.Aces == []


@pytest.mark.parametrize('num_workers', [1, 2])
def test_gmsa_membership_reaches_export_and_survives_cache(raw_user, tmp_path, num_workers):
    from bofhound.cache import ObjectCache
    from bofhound.ad.helpers import PropertiesLevel

    raw_user['msds-groupmsamembership'] = gmsa_descriptor((0, 0, 0x10))
    with ObjectCache(str(tmp_path / 'cache.db')) as cache:
        objects = cache.merge_ldap_objects([raw_user])
        for obj in objects:
            cache.store_object(obj)
        cache.commit()
    with ObjectCache(str(tmp_path / 'cache.db')) as cache:
        objects = cache.merge_ldap_objects([])

    adds = ADDS()
    other_user = dict(raw_user,
                      objectsid='S-1-5-21-3539700351-1165401899-3544196954-1002',
                      distinguishedname='CN=Other,CN=Users,DC=test,DC=lab',
                      samaccountname='Other')
    adds.import_objects(objects + [other_user])
    adds.process(num_workers=num_workers)
    exported = adds.users[0].to_json(PropertiesLevel.Standard)
    assert any(ace['RightName'] == 'ReadGMSAPassword' for ace in exported['Aces'])


def test_parse_gmsa_membership():
    """ReadGMSAPassword edges are derived from msDS-GroupMSAMembership SD."""
    # SD with two ACCESS_ALLOWED_ACEs granting access to two SIDs
    gmsa_sd = 'AQAEgAAAAAAAAAAAAAAAABQAAAACAFAAAgAAAAAAJAD/AQ8AAQUAAAAAAAUVAAAAf4r70iufdkVaJ0DT0gQAAAAAJAD/AQ8AAQUAAAAAAAUVAAAAf4r70iufdkVaJ0DTLhYAAA=='
    gmsa_user = {
        'objectsid': 'S-1-5-21-3539700351-1165401899-3544196954-9999',
        'samaccounttype': '805306368',
        'samaccountname': 'gmsa_svc$',
        'distinguishedname': 'CN=gmsa_svc,CN=Managed Service Accounts,DC=test,DC=lab',
        'msds-groupmsamembership': gmsa_sd,
    }
    adds = ADDS()
    adds.import_objects([gmsa_user])

    user = adds.users[0]
    assert user.RawGMSAMembership == gmsa_sd

    adds.parse_gmsa_membership(user)

    gmsa_aces = [a for a in user.Aces if a['RightName'] == 'ReadGMSAPassword']
    assert len(gmsa_aces) == 2
    sids = {a['PrincipalSID'] for a in gmsa_aces}
    assert 'S-1-5-21-3539700351-1165401899-3544196954-1234' in sids
    assert 'S-1-5-21-3539700351-1165401899-3544196954-5678' in sids
    for ace in gmsa_aces:
        assert ace['IsInherited'] is False


def test_parse_gmsa_membership_skips_system_sids():
    """GMSA parsing ignores Creator Owner, Local System, Self."""
    import struct, base64

    def _build_sd_with_sid(sid_sub_authorities):
        sid_bytes = struct.pack('<BB', 1, len(sid_sub_authorities))
        sid_bytes += struct.pack('>6B', 0, 0, 0, 0, 0, 5)
        for sa in sid_sub_authorities:
            sid_bytes += struct.pack('<I', sa)

        ace_size = 4 + 4 + len(sid_bytes)
        ace = struct.pack('<BBH', 0x00, 0x00, ace_size)
        ace += struct.pack('<I', 0x000F01FF)
        ace += sid_bytes

        dacl_size = 8 + len(ace)
        dacl = struct.pack('<BBHHH', 0x02, 0x00, dacl_size, 1, 0x0000)
        dacl += ace

        sd = struct.pack('<BBH', 1, 0, 0x8004)
        sd += struct.pack('<IIII', 0, 0, 0, 20)
        sd += dacl
        return base64.b64encode(sd).decode()

    # S-1-5-18 (Local System)
    system_sd = _build_sd_with_sid([18])

    gmsa_user = {
        'objectsid': 'S-1-5-21-3539700351-1165401899-3544196954-9999',
        'samaccounttype': '805306368',
        'samaccountname': 'gmsa_svc$',
        'distinguishedname': 'CN=gmsa_svc,CN=Managed Service Accounts,DC=test,DC=lab',
        'msds-groupmsamembership': system_sd,
    }
    adds = ADDS()
    adds.import_objects([gmsa_user])

    user = adds.users[0]
    adds.parse_gmsa_membership(user)

    gmsa_aces = [a for a in user.Aces if a['RightName'] == 'ReadGMSAPassword']
    assert len(gmsa_aces) == 0


@pytest.mark.parametrize('size', [64, 128])
@pytest.mark.parametrize('forward_members_present', [False, True], ids=['reverse-only', 'both-directions'])
def test_group_membership_deduplication_has_linear_comparison_budget(size, forward_members_present):
    """Bound identifier comparisons, without relying on machine speed or timing."""
    comparisons = 0

    class CountingSid(str):
        __hash__ = str.__hash__

        def __eq__(self, other):
            nonlocal comparisons
            comparisons += 1
            return str.__eq__(self, other)

    group_dn = 'CN=Group,DC=example,DC=test'
    users = [{
        'objectsid': f'S-1-5-21-111-222-333-{1000 + index}',
        'samaccounttype': '805306368',
        'samaccountname': f'user{index}',
        'distinguishedname': f'CN=User{index},DC=example,DC=test',
        'memberof': group_dn,
    } for index in range(size)]
    group = {
        'objectsid': 'S-1-5-21-111-222-333-2000',
        'samaccounttype': '268435456',
        'samaccountname': 'group',
        'distinguishedname': group_dn,
    }
    if forward_members_present:
        group['member'] = ', '.join(user['distinguishedname'] for user in users)
    adds = ADDS()
    adds.import_objects([*users, group])
    for user in adds.users:
        user.ObjectIdentifier = CountingSid(user.ObjectIdentifier)

    adds.resolve_group_members()
    resolution_comparisons = comparisons

    members = adds.groups[0].Members
    assert len(members) == size
    assert {str(member['ObjectIdentifier']) for member in members} == {
        user['objectsid'] for user in users
    }
    assert all(member['ObjectType'] == 'User' for member in members)
    # Generous linear allowance: current list scans require roughly size**2 / 2.
    assert resolution_comparisons <= 8 * size, (
        f'{resolution_comparisons} SID comparisons for {size} group members'
    )
