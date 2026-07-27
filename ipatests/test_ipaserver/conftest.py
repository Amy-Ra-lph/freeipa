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
