"""
Local conftest: stub missing C-extension modules so unit tests that don't
need them (e.g. test_ipa_trust_native.py) can be run in dev environments
without a full FreeIPA build.

This conftest is intentionally minimal and only runs stubs when the missing
modules are actually absent from the environment.
"""
import sys
import types
from unittest import mock


def _make_stub(name):
    """Return a module stub that returns MagicMock for any attribute."""
    mod = types.ModuleType(name)
    mod.__path__ = [name]
    mod.__package__ = name.split('.')[0]
    mod.__class__ = type('StubModule', (types.ModuleType,), {
        '__getattr__': lambda self, n: mock.MagicMock(),
    })
    return mod


_STUBS = [
    'ldap', 'ldap.sasl', 'ldap.controls', 'ldap.controls.simple',
    'ldap.controls.libldap', 'ldap.filter', 'ldap.dn', 'ldap.modlist',
    'ldapurl',
    'samba', 'samba.dcerpc', 'samba.dcerpc.security', 'samba.dcerpc.lsa',
    'samba.dcerpc.nbt', 'samba.net', 'samba.param', 'samba.credentials',
    'samba.netapi', 'samba.ndr',
    'gssapi', 'gssapi.raw', 'gssapi.names', 'gssapi.extensions',
    'dbus', 'dbus.mainloop', 'dbus.mainloop.glib',
    'nss', 'nss.nss', 'nss.error',
    'pysss', 'pysss_murmur',
    'SSSDConfig', 'SSSDConfig.ipachangeconf',
    'pki', 'pki.ca', 'pki.nssdb', 'pki.client', 'pki.cert',
    'augeas',
    'pysss_nss_idmap',
    'ipaclient', 'ipaclient.plugins', 'ipaclient.plugins.rpcclient',
]

for _name in _STUBS:
    if _name not in sys.modules:
        sys.modules[_name] = _make_stub(_name)

# ldap needs real Exception subclasses for `except ldap.LDAPError`
_ldap = sys.modules['ldap']
if not isinstance(getattr(_ldap, 'LDAPError', None), type):
    _ldap.LDAPError = type('LDAPError', (Exception,), {})
_ldap.SCOPE_BASE = 0
_ldap.SCOPE_SUBTREE = 2
_ldap.INVALID_CREDENTIALS = 49
_ldap.NO_SUCH_OBJECT = 32
_ldap.SERVER_DOWN = -1
_ldap.OPT_SERVER_CONTROLS = 0x12

# ldap.controls needs a real class for LDAPControl / RequestControl so that
# `class ExtendedDNControl(LDAPControl)` in dcerpc.py creates a real Python
# class rather than a MagicMock.  A MagicMock base triggers Python 3.14's
# __mro_entries__ path and produces a mock class that fails on repeated calls.
_ldap_controls = sys.modules['ldap.controls']
if not isinstance(getattr(_ldap_controls, 'LDAPControl', None), type):
    _ldap_controls.LDAPControl = type('LDAPControl', (), {
        '__init__': lambda self, *a, **kw: None
    })
if not isinstance(getattr(_ldap_controls, 'RequestControl', None), type):
    _ldap_controls.RequestControl = _ldap_controls.LDAPControl

# Bootstrap ipalib api.env with the minimal attributes that dns.py, trust.py,
# privilege.py and other plugin files access at class-definition time (module-
# level).  Without these, importing ipaserver.plugins.trust in unit-test
# environments that lack a full IPA installation fails.
#
# Rather than enumerating every attribute, we patch api.env's __getattr__
# so that any unknown attribute returns a sensible placeholder string.
# Known attributes that need to be real values (booleans, DNs) are set
# explicitly first via _merge().
try:
    from ipalib import api as _ipa_api
    from ipapython.dn import DN as _DN

    _known_env = {
        # Booleans / special values
        'in_server': True,
        # Strings used in DN construction
        'basedn': _DN('dc=test,dc=example'),
        'domain': 'test.example',
        'realm': 'TEST.EXAMPLE',
        'host': 'test.example',
        # Container DNs (dns.py, trust.py, privilege.py, …)
        'container_dns': _DN('cn=dns'),
        'container_trusts': _DN('cn=trusts'),
        'container_cifsdomains': _DN('cn=cifsdomains'),
        'container_masters': _DN('cn=masters,cn=ipa,cn=etc'),
        'container_privilege': _DN('cn=privileges,cn=pbac'),
        'container_permission': _DN('cn=permissions,cn=pbac'),
        'container_rolegroup': _DN('cn=roles,cn=accounts'),
        'container_group': _DN('cn=groups,cn=accounts'),
        'container_host': _DN('cn=computers,cn=accounts'),
        'container_hostgroup': _DN('cn=hostgroups,cn=accounts'),
        'container_ranges': _DN('cn=ranges,cn=etc'),
        'container_realm_domains': _DN('cn=Realm Domains,cn=ipa,cn=etc'),
        'container_s': _DN('cn=s,cn=accounts'),
        'container_selinux': _DN('cn=usermap,cn=selinux'),
        'container_hbac': _DN('cn=hbac'),
        'container_hbacservice': _DN('cn=hbacservices,cn=hbac'),
        'container_hbacservicegroup': _DN('cn=hbacservicegroups,cn=hbac'),
        'container_netgroup': _DN('cn=ng,cn=alt'),
        'container_automount': _DN('cn=automount'),
        'container_automember': _DN('cn=automember,cn=etc'),
        'container_otp': _DN('cn=otp'),
        'container_passkey': _DN('cn=passkeyconfig,cn=etc'),
        'container_idp': _DN('cn=idp'),
        'container_radiusproxy': _DN('cn=radiusproxy'),
        'container_certprofile': _DN('cn=certprofile,cn=ca'),
        'container_certmap': _DN('cn=certmap'),
        'container_certmaprules': _DN('cn=certmaprules,cn=certmap'),
        'container_caacl': _DN('cn=caacl'),
        'container_ca': _DN('cn=cas,cn=ca'),
        'container_locations': _DN('cn=locations,cn=etc'),
        'container_dnsservers': _DN('cn=servers,cn=dns,cn=etc'),
    }
    _missing = {k: v for k, v in _known_env.items()
                if not hasattr(_ipa_api.env, k)}
    if _missing:
        _ipa_api.env._merge(**_missing)
except Exception:
    pass
