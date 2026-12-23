# Changelog

## [Unreleased]
### Fixed
- Retry saved GitHub artifact downloads when freshly uploaded files are not yet visible, without retaining partial downloads or rebuilding release packages.
### Changed
- Add a Pepy total-downloads badge to the README banner.
- Update GitHub Actions to pinned releases with native Node.js 24 support.

## [0.5.2] - 2026-12-23
### Added
- Parse [ldeep](https://github.com/franc-pentest/ldeep) JSON output with `--parser ldeep`, including the configuration and schema dumps of `ldeep ldap ... all` and security descriptors collected with `--security_desc`.
- Export ReadGMSAPassword relationships from collected gMSA membership security descriptors.
- Display the installed package version with `--version` / `-V` and in the startup banner.
### Changed
- Refresh the README with current parsers, CLI options, cache behavior, and development instructions.

## [0.5.1] - 2026-10-23
### Added
- Parse raw OpenLDAP ldapsearch output with `--parser ldif`, including binary SID/GUID values and cached SID history (#70).
### Fixed
- Preserve BRC4 records across output interruptions and files, keep date interpretation consistent, and resolve reverse group memberships without quadratic scans (#70).
- Retain user SID history in exported properties and prevent stale cached memberOf links from restoring explicitly removed group members (#70).
- Run the PyTest workflow on supported Python 3.10 with a pinned Poetry version.
- Wait for uploaded packages and newly created GitHub drafts to become visible before verification; keep final release verification read-only until publishing.

## [0.5.0] - 2026-10-22
### Performance
- Parallel ACL and file parsing, SQLite caching, and lookup tables for large datasets (#50).
### Added
- Manual release workflow with TestPyPI upload/install rehearsal, production approval, GitHub-generated release notes, and identical package artifacts published through Trusted Publishing.
- Regression coverage for issue #22: inherited computer-only Full Control on MicrosoftDNS, including schema name case handling and parallel processing.
- Performance options: `--workers`, `--no-cache`, `--cache-file`, `--cache-stats`, and `--context-from` (#50).
- Check BloodHound connectivity and credentials before parsing, bound HTTP request timeouts, and support retrying existing JSON/zip output with `--upload-only` (#64).
### Fixed
- Keep cached group membership links bound to known identities through renames and DN reuse (#50).
- Preserve each identity’s attributes through chained or swapped same-batch renames (#50).
- Evict stale DN owners and all their identity aliases before exporting or persisting renamed objects (#50).
- Resolve cached partial renames through independent SID/GUID aliases and keep enriched identities unique on disk (#50).
- Preserve parser accumulation across reused serial/parallel pipelines and the process_file entry point (#50).
- Discard old attributes and ACLs when a different stable identity reuses a cached DN (#50).
- Abort on file/ACL worker failures before writing output or advancing the cache; bound pending process tasks (#50).
- Preserve stream adapters, parser configuration, input ordering, and records spanning files during parallel parsing (#50).
- Use the current ACL parser in process workers so schema restrictions, inherit-only flags, and LAPS rights match sequential output (#50).
- Resolve CA hosting computers from external cached context while preferring current collected hosts (#50).
- Preserve complete accumulated LDAP snapshots, detect changed raw attributes, and commit cache updates only after successful output (#50).
- Store cache objects as data-only JSON and reject incompatible legacy caches without loading them (#50).
- Preserve inherited ACL edges for standard AD classes when schema objects are missing, honoring collected mappings and class restrictions (#65).
- Exclude inherit-only ACEs from permissions on the current object, including inherited ACEs (#65).
- Return a failing exit status for unsuccessful BloodHound uploads and skip directories in upload-only mode (#64).
- Handle renewed CA objects with multiple cacertificate values and skip malformed certificate candidates (#63).
- Prevent default group generation from crashing when a computer has no primary group SID (#61).
- Skip unresolved containment references when a parent object has no GUID (#62).
## [0.4.25] - 4/25/2026
### Fixes
- Fixed issue causing crash if OC2 task did not recieve output [#60](https://github.com/coffeegist/bofhound/pull/60)

## [0.4.24] - 3/31/2026
### Added
- Support for LAPSv2 [#58](https://github.com/coffeegist/bofhound/pull/58)

### Fixes
- Fix reference to non-existent attribute reference in log statement during local group membership parsing [#57](https://github.com/coffeegist/bofhound/issues/57)
- TrustDirection and TrustType value handling [#56](https://github.com/coffeegist/bofhound/pull/56)
- Malformed certificate object handling [#55](https://github.com/coffeegist/bofhound/pull/55)

## [0.4.23] - 1/29/2026
### Fixes
- Fix crash occuring when certificate template `mspki-template-schema-version` attribute is not present ([#52](https://github.com/coffeegist/bofhound/issues/52))

## [0.4.22] - 1/29/2026
### Fixes
- ACL parsing fixes to more closely mirror SharpHound ([#53](https://github.com/coffeegist/bofhound/pull/53/))

## [0.4.21] - 1/14/2026
### Added
- Add ability to parse dnsNode objects and add IP addresses to computer properties by matching on dNSHostName [#51](https://github.com/coffeegist/bofhound/pull/51)

## [0.4.20] - 12/16/2025
### Fixes
- Fix [#46](https://github.com/coffeegist/bofhound/issues/46) which caused well-known SIDs (groups) to be mising from bofhound output

## [0.4.19] - 12/12/2025
### Fixes
- Fix [#47](https://github.com/coffeegist/bofhound/issues/47)

## [0.4.18] - 11/22/2025
### Fixes
- Fix ADCSESC1 edge creation
- Fix [#44](https://github.com/coffeegist/bofhound/issues/44)

## [0.4.17] - 10/30/2025
### Performance
- Optimized group membership resolution algorithm from polynomial to linear complexity using reverse index lookups
- Reduced computational operations in `resolve_group_members` method significantly, especially for larger domains

### Added
- Benchmarking utilities for performance testing (benchmark.py)
- Development dependencies: memory-profiler, matplotlib, line-profiler

### Changed
- Improved type hints in ADDS class for better code clarity
- Enhanced debug logging messages for object properties
- Code formatting improvements in BloodHoundWriter methods

## [0.4.16] - 10/27/2025
### Changed
- Refactored parser pipeline to use streaming input architecture with generator-based file reading
- Introduced DataStream abstraction (FileDataStream, OutflankDataStream, MythicDataStream)
- Implemented BoundaryBasedParser pattern for consistent parser behavior
- Streamlined parser registration in ParsingPipelineFactory

## [0.4.15] - 9/23/2025
### Fixed
- Pinned Click to version 8.1.8 to prevent typer help menu crashes
- Fixed dead blog links in the README

## [0.4.14] - 9/22/2025
### Fixed
- Patch crash that can occur in cert processing [#37](https://github.com/coffeegist/bofhound/issues/37) - merge [#38](https://github.com/coffeegist/bofhound/pull/38)

## [0.4.13] - 8/9/2025
### Fixed
- Remove duplicated `msds-allowedtodelegateto` dict from computer object properties


## [0.4.12] - 7/31/2025
### Fixed
- Fixes for BRc4 attribute formatting
- Ensure SID and object type properties exist when creating delegation edges


## [0.4.11] - 7/24/2025
### Fixed
- Modified ObjectIdentifier/ObjectGuid properties to be uppercase so object correlation in BHCE happens correctly

## [0.4.10] - 7/9/2025
### Changed
- Targeted logfile name syntax changed to be more generic (no longer tied to pyldapsearch) to work with SoaPy

## [0.4.9] - 6/25/2025
### Added
- Support for pasing ldapsearch BOF results from Mythic C2 callbacks
- Ability to upload output files directly to BHCE

## [0.4.8] - 5/12/2025
### Fixed
- Check for `operatingsystemservicepack` property to prevent key error - [merge #30](https://github.com/coffeegist/bofhound/pull/30)
- Check for `CertTemplates` property to prevent type error - [merge #31](https://github.com/coffeegist/bofhound/pull/31)

## [0.4.7] - 04/29/2025
### Added
- Ability to handle schemaIdGuids from ADExplorer LDIF output

### Fixed
- Improved fix for [#12](https://github.com/coffeegist/bofhound/issues/12) by keying on the `securityIdentifier` attribute on trust objects

## [0.4.6] - 04/07/2025
#### Fixed
- Removed log statement clogging debug output [#19](https://github.com/coffeegist/bofhound/issues/19)
- Update deprecated pyproject.toml syntax [#20](https://github.com/coffeegist/bofhound/issues/20)

## [0.4.5] - 12/17/2024
#### Added
- Support for pasing ldapsearch BOF results within OutflankC2 log files

## [0.4.4] - 12/13/2024
### Fixed
- Addressed [#13](https://github.com/coffeegist/bofhound/issues/13)
- Catch error is ACL paring fails for an object

## [0.4.3] - 10/30/2024
### Added
- Support for pasing ldapsearch BOF results within Havoc log files

### Changed
- Parsers now can inherit from the `LdapSearchBofParser` (since support for other C2s usually still relies on the same BOF) to cut down on code copypasta
- The `GenericParser` class (used to parse local group memberships, session data) is now called from main parsers (`LdapSearchBofParser`, `HavocParser`, etc.) to prevent each logfile from being opened, read, formatted, and parsed twice (each file is now read once and just parsed twice, once for LDAP objects and once for local objects)

## [0.4.2] - 10/24/2024
### Fixed
- Addressed [#12](https://github.com/coffeegist/bofhound/issues/12), an issue with duplicate trusted domain objects

## [0.4.1] - 10/22/2024
### Fixed
- Addressed [#10](https://github.com/coffeegist/bofhound/issues/10), an issue with the `ContainedBy` attribute in output JSON

## [0.4.0] - 10/20/2024
### Added
- Models for ADCS objects and abuse
    - AIACAs
    - Root CAs
    - Enterprise CAs
    - Certificate Templates
    - Issuance Policies
    - NTAuth Stores

### Changed
- Split `--all-properties` into 3 levels of properties
    - `Standard` to closely mirror object attributes shown by SharpHound/BHCE
    - `Member` to include `member` and `memberOf` properties (and a few others)
    - `All` to include all properties parsed by bofhound

## [0.3.1] - 1/25/2024
### Fixed
- GPO JSON file not matching JSON definition for BHCE
    - `domainsid` property gets set on all GPO objects now (requires domain objects to be queried)

## [0.3.0] - 12/27/2023
### Added
- ADDS model for AD crossRef objects (referrals)
- Models for Local objects (sessions and local group memberships)
- Parsers for registry sessions, privileged sessions, sessions and local group memberships
- ADDS processing logic to tie local group/session data to a computer object

## [0.2.1] - 08/09/2023
### Changed
- Updated output JSON to v5 (BloodHound CE) specs

## [0.2.0] - 03/28/2023
### Added
- New parser to support parsing LDAP Sentinel data from BRc4 logs

### Changed
- Modified logic for how group memberships are determined
    - Prior method was iterate through DNs in groups' `member` attribute and adding objects with matching DNs
    - Since BRc4 does not store DNs in the `member` attibute, added iteration over objects' `memberOf` attribute and add to groups with matching DN (i.e. membership is now calculated from both sides of relationship)

## [v0.1.2] - 2/10/2023
### Changed
- Updated ACL parsing function to current version BloodHound.py
- Updated `typer` and `bloodhound-python` dependencies
- Added the `memberof` attrbute to the common properties displayed for users, computers and groups

## [v0.1.1] - 8/11/2022
### Fixed
- Bug where domain trusts queried more than once would appear duplicated in the BH UI

## [v0.1.0] - 6/9/2022
### Added
- Parsing support for Group Policy Objects
- Parsing support for Organizational Unit objects
- Parsing support for Trusted Domain objects

### Fixed
- Bug causing crash when handling non-base64 encoded SchemaIDGUID/nTSecurityDescriptor attributes

## [v0.0.1] - 5/9/2022
### Added
- Prepped for initial release and PyPI package
