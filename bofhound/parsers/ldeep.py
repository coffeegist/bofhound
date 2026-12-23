"""Implementation of parser for the JSON written by ldeep (https://github.com/franc-pentest/ldeep)."""
import re
import json
import base64
import socket
import struct
from uuid import UUID
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from typing_extensions import override
from impacket.ldap.ldaptypes import LDAP_SID

from bofhound.logger import logger
from .types import ObjectType, ToolParser


# ldeep renders these bitmasks as 'FLAG_A | FLAG_B' (ldeep/views/constants.py)
USER_ACCOUNT_CONTROL = {
    "SCRIPT": 0x0001, "ACCOUNTDISABLE": 0x0002, "HOMEDIR_REQUIRED": 0x0008,
    "LOCKOUT": 0x0010, "PASSWD_NOTREQD": 0x0020, "PASSWD_CANT_CHANGE": 0x0040,
    "ENCRYPTED_TEXT_PWD_ALLOWED": 0x0080, "TEMP_DUPLICATE_ACCOUNT": 0x0100,
    "NORMAL_ACCOUNT": 0x0200, "INTERDOMAIN_TRUST_ACCOUNT": 0x0800,
    "WORKSTATION_TRUST_ACCOUNT": 0x1000, "SERVER_TRUST_ACCOUNT": 0x2000,
    "DONT_EXPIRE_PASSWORD": 0x10000, "MNS_LOGON_ACCOUNT": 0x20000,
    "SMARTCARD_REQUIRED": 0x40000, "TRUSTED_FOR_DELEGATION": 0x80000,
    "NOT_DELEGATED": 0x100000, "USE_DES_KEY_ONLY": 0x200000,
    "DONT_REQ_PREAUTH": 0x400000, "PASSWORD_EXPIRED": 0x800000,
    "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000, "PARTIAL_SECRETS_ACCOUNT": 0x04000000,
}
GROUP_TYPE = {
    "NONE": 0x0, "SYSTEM_GROUP": 0x1, "GLOBAL_GROUP": 0x2, "DOMAIN_LOCAL_GROUP": 0x4,
    "UNIVERSAL_GROUP": 0x8, "APP_BASIC_GROUP": 0x10, "APP_QUERY_GROUP": 0x20,
    "SECURITY_ENABLED": 0x80000000,
}
TRUST_ATTRIBUTES = {
    "NON_TRANSITIVE": 0x1, "UPLEVEL_ONLY": 0x2, "QUARANTINED_DOMAIN": 0x4,
    "FOREST_TRANSITIVE": 0x8, "CROSS_ORGANIZATION": 0x10, "WITHIN_FOREST": 0x20,
    "TREAT_AS_EXTERNAL": 0x40, "USES_RC4_ENCRYPTION": 0x80, "USES_AES_KEYS": 0x100,
    "CROSS_ORGANIZATION_NO_TGT_DELEGATION": 0x200, "PIM_TRUST": 0x400,
    "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION": 0x800,
}
KERBEROS_ENC_TYPE = {
    "NONE": 0x0, "DES-CBC-CRC": 0x1, "DES-CBC-MD5": 0x2, "RC4-HMAC": 0x4,
    "AES128-CTS-HMAC-SHA1-96": 0x8, "AES256-CTS-HMAC-SHA1-96": 0x10,
}
PWD_PROPERTIES = {
    "DOMAIN_PASSWORD_COMPLEX": 0x1, "DOMAIN_PASSWORD_NO_ANON_CHANGE": 0x2,
    "DOMAIN_PASSWORD_NO_CLEAR_CHANGE": 0x4, "DOMAIN_LOCKOUT_ADMINS": 0x8,
    "DOMAIN_PASSWORD_STORE_CLEARTEXT": 0x10, "DOMAIN_REFUSE_PASSWORD_CHANGE": 0x20,
}
SAM_ACCOUNT_TYPE = {
    "SAM_DOMAIN_OBJECT": 0x0, "SAM_GROUP_OBJECT": 0x10000000,
    "SAM_NON_SECURITY_GROUP_OBJECT": 0x10000001, "SAM_ALIAS_OBJECT": 0x20000000,
    "SAM_NON_SECURITY_ALIAS_OBJECT": 0x20000001, "SAM_USER_OBJECT": 0x30000000,
    "SAM_NORMAL_USER_ACCOUNT": 0x30000000, "SAM_MACHINE_ACCOUNT": 0x30000001,
    "SAM_TRUST_ACCOUNT": 0x30000002, "SAM_APP_BASIC_GROUP": 0x40000000,
    "SAM_APP_QUERY_GROUP": 0x40000001, "SAM_ACCOUNT_TYPE_MAX": 0x7FFFFFFF,
}

# ldap3 turns these FILETIME integers into datetimes, the BH models want the integers back
FILETIME_ATTRS = frozenset([
    'badpasswordtime', 'lastlogoff', 'lastlogon', 'pwdlastset', 'accountexpires',
    'lockouttime', 'lastlogontimestamp', 'creationtime', 'builtincreationtime',
    'ms-mcs-admpwdexpirationtime', 'mslaps-passwordexpirationtime',
])
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
FILETIME_MAX = 9223372036854775807
GENERALIZED_TIME_ATTRS = frozenset(['whencreated', 'whenchanged', 'dscorepropagationdata'])

ISO_DATETIME = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?([+-]\d{2}:\d{2}|Z)?$')

# ACE types followed by object flags and GUIDs
OBJECT_ACE_TYPES = frozenset([0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0F, 0x10])
SE_SACL_PRESENT = 0x0010
SE_DACL_PRESENT = 0x0004


class LdeepParser(ToolParser):
    """
    Parses the JSON ldeep writes for verbose queries and 'ldeep ldap ... all <prefix>'.

    ldeep pretty-prints records one after another ('[{', '},', '{', ..., '}]'),
    every nested value being indented, so records are cut at column 0 lines.
    """

    def __init__(self):
        self._current_record_lines: List[str] = []
        self._records: List[Dict[str, Any]] = []
        self._warned_formatted_sd = False

    @property
    def tool_name(self) -> str:
        return "ldeep"

    @property
    def produces_object_type(self) -> ObjectType:
        return ObjectType.LDAP_OBJECT

    @property
    def has_pending_input(self):
        """Whether parsing this file independently could lose cross-file state."""
        return bool(self._current_record_lines)

    @override
    def process_line(self, line: str) -> None:
        line = line.rstrip('\r\n')

        if line in ('{', '[{'):
            if self._current_record_lines:
                logger.debug("Discarding incomplete ldeep record")
            self._current_record_lines = ['{']
            return

        if not self._current_record_lines:
            return

        if line in ('}', '},', '}]'):
            self._current_record_lines.append('}')
            self._save_current_record()
            return

        self._current_record_lines.append(line)

    @override
    def get_results(self) -> List[Dict[str, Any]]:
        if self._current_record_lines:
            logger.debug("Discarding incomplete ldeep record at end of input")
            self._current_record_lines = []
        return self._records

    def _save_current_record(self) -> None:
        text = '\n'.join(self._current_record_lines)
        self._current_record_lines = []
        try:
            record = json.loads(text)
        except json.JSONDecodeError:
            logger.debug("Failed to decode ldeep record, skipping it")
            return

        attributes = self._convert_record(record)
        if attributes:
            self._records.append(attributes)

    def _convert_record(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """Turn an ldeep record into the attribute strings the BH models expect"""
        # server info and other non-entry output
        if not isinstance(record, dict) or 'dn' not in record:
            return {}

        attributes: Dict[str, Any] = {}
        for key, value in record.items():
            key = key.lower()
            value = self._convert_attribute(key, value)
            if value is not None:
                attributes[key] = value

        # ldap3 adds the entry DN to every record, it is not an attribute of the object
        dn = attributes.pop('dn', None)
        if not dn:
            return {}
        attributes.setdefault('distinguishedname', dn)
        return attributes

    def _convert_attribute(self, key: str, value: Any) -> Any:
        if value is None or value == [] or value == '':
            return None

        if key == 'ntsecuritydescriptor':
            return self._convert_security_descriptor(value)

        if key == 'sidhistory':
            values = value if isinstance(value, list) else [value]
            try:
                return [_sid_to_bytes(sid) for sid in values]
            except Exception:
                logger.warning("Failed to parse sIDHistory: %s", value)
                return None

        if key == 'dnsrecord':
            values = value if isinstance(value, list) else [value]
            records = [_build_dns_record(record) for record in values]
            records = [record for record in records if record]
            return ', '.join(records) if records else None

        if isinstance(value, list):
            values = [self._convert_value(key, item) for item in value]
            values = [item for item in values if item is not None]
            return ', '.join(values) if values else None

        return self._convert_value(key, value)

    def _convert_value(self, key: str, value: Any) -> Optional[str]:
        """Convert a single value to the string the ldapsearch BOF would print"""
        if value is None or isinstance(value, (dict, list)):
            return None
        if isinstance(value, bool):
            return 'TRUE' if value else 'FALSE'
        if isinstance(value, int):
            return str(value)
        if not isinstance(value, str):
            return str(value)

        try:
            match key:
                case 'useraccountcontrol':
                    return str(_parse_bitmask(value, USER_ACCOUNT_CONTROL))
                case 'grouptype':
                    group_type = _parse_bitmask(value, GROUP_TYPE)
                    # AD stores groupType as a signed 32 bit integer
                    if group_type & 0x80000000:
                        group_type -= 1 << 32
                    return str(group_type)
                case 'trustattributes':
                    return str(_parse_bitmask(value, TRUST_ATTRIBUTES))
                case 'msds-supportedencryptiontypes':
                    return str(_parse_bitmask(value, KERBEROS_ENC_TYPE))
                case 'pwdproperties':
                    return str(_parse_bitmask(value, PWD_PROPERTIES))
                case 'samaccounttype':
                    if value.lstrip('-').isdigit():
                        return value
                    return str(SAM_ACCOUNT_TYPE[value])
                case 'objectguid':
                    return value.strip('{}')
        except (KeyError, ValueError):
            logger.debug("Failed to convert ldeep %s value: %s", key, value)
            return None

        if key in FILETIME_ATTRS | GENERALIZED_TIME_ATTRS and ISO_DATETIME.match(value):
            try:
                timestamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
            except ValueError:
                return value
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            if key in FILETIME_ATTRS:
                return str(_to_filetime(timestamp))
            return timestamp.astimezone(timezone.utc).strftime('%Y%m%d%H%M%S.0Z')

        return value

    def _convert_security_descriptor(self, value: Any) -> Optional[str]:
        """ldeep parses nTSecurityDescriptor into a dict, rebuild the binary form"""
        if isinstance(value, str):
            return value
        if not isinstance(value, dict):
            return None
        try:
            return base64.b64encode(_build_security_descriptor(value)).decode('ascii')
        except Exception as e:
            # 'ldeep ldap ... -v <command>' displays SDs with names instead of raw values
            if not self._warned_formatted_sd:
                logger.warning(
                    "Unable to rebuild an ldeep nTSecurityDescriptor (%s); ACLs are only "
                    "available from the raw descriptors written by 'ldeep --security_desc ldap ... all'", e
                )
                self._warned_formatted_sd = True
            return None


def _parse_bitmask(value: str, flags: Dict[str, int]) -> int:
    """Reverse ldeep's format_bitmask: 'A | B | 0x4000 (Unknown)'"""
    if value.lstrip('-').isdigit():
        return int(value)
    if value == 'Unknown':
        return 0
    result = 0
    for flag in value.split(' | '):
        flag = flag.strip()
        if flag.endswith('(Unknown)'):
            result |= int(flag.split()[0], 16)
        else:
            result |= flags[flag]
    return result


def _to_filetime(timestamp: datetime) -> int:
    if timestamp.year == 9999:
        return FILETIME_MAX
    delta = timestamp - FILETIME_EPOCH
    return (delta.days * 86400 + delta.seconds) * 10**7 + delta.microseconds * 10


def _sid_to_bytes(sid: str) -> bytes:
    ldap_sid = LDAP_SID()
    ldap_sid.fromCanonical(sid)
    return ldap_sid.getData()


def _guid_to_bytes(guid: str) -> bytes:
    return UUID(guid.strip('{}')).bytes_le


def _build_dns_record(value: Any) -> Optional[str]:
    """ldeep keeps 'A 10.0.0.1' / 'AAAA ::1' from a dnsRecord, rebuild a DNS_RECORD"""
    if not isinstance(value, str) or ' ' not in value:
        return None
    record_type, target = value.split(' ', 1)
    try:
        if record_type == 'A':
            data, type_id = socket.inet_aton(target), 1
        elif record_type == 'AAAA':
            data, type_id = socket.inet_pton(socket.AF_INET6, target), 28
        else:
            return None
    except OSError:
        return None
    # DataLength, Type, Version, Rank, Flags, Serial, TtlSeconds, Reserved, TimeStamp
    header = struct.pack('<HHBBHIIII', len(data), type_id, 5, 0xF0, 0, 0, 0, 0, 0)
    return base64.b64encode(header + data).decode('ascii')


def _build_ace(ace: Dict[str, Any]) -> bytes:
    ace_type = ace['Raw Type']
    body = struct.pack('<I', ace['Raw Access Required'])
    if ace_type in OBJECT_ACE_TYPES:
        object_flags = ace.get('Raw Object Flags', 0)
        body += struct.pack('<I', object_flags)
        if object_flags & 0x1:
            body += _guid_to_bytes(ace['GUID'])
        if object_flags & 0x2:
            body += _guid_to_bytes(ace['Inherited GUID'])
    body += _sid_to_bytes(ace['SID'])
    return struct.pack('<BBH', ace_type, ace['Raw Flags'], 4 + len(body)) + body


def _build_acl(acl: Dict[str, Any]) -> bytes:
    aces = b''.join(_build_ace(ace) for ace in acl['ACEs'])
    return struct.pack('<HHI', acl['Revision'], 8 + len(aces), len(acl['ACEs'])) + aces


def _build_security_descriptor(sd: Dict[str, Any]) -> bytes:
    """Inverse of ldeep.utils.sddl.parse_ntSecurityDescriptor"""
    control = sd['Raw Type']
    owner = _sid_to_bytes(sd['Owner SID'])
    group = _sid_to_bytes(sd['Group SID'])
    sacl = _build_acl(sd['SACL']) if 'SACL' in sd else b''
    dacl = _build_acl(sd['DACL']) if 'DACL' in sd else b''
    if not sacl:
        control &= ~SE_SACL_PRESENT
    if not dacl:
        control &= ~SE_DACL_PRESENT

    offset = 20
    owner_offset, offset = offset, offset + len(owner)
    group_offset, offset = offset, offset + len(group)
    sacl_offset, offset = (offset if sacl else 0), offset + len(sacl)
    dacl_offset = offset if dacl else 0

    header = struct.pack('<HHIIII', sd['Revision'], control,
                         owner_offset, group_offset, sacl_offset, dacl_offset)
    return header + owner + group + sacl + dacl
