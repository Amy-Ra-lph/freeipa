# Copyright (C) 2026 Red Hat
# see file 'COPYING' for use and warranty information
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
"""Unit tests for IPA-to-IPA native trust key exchange."""

import pytest
from unittest import mock
from ipaserver.install import installutils


class TestKadminTrustHelpers:
    """Tests for kadmin keytab export/import helpers."""

    def test_kadmin_ktadd_export_calls_kadmin(self, tmp_path):
        """kadmin_ktadd_export runs 'ktadd -k <path> -e <etype> <principal>'."""
        keytab = str(tmp_path / "test.keytab")
        with mock.patch.object(installutils, 'kadmin') as mock_kadmin:
            mock_kadmin.return_value = mock.MagicMock(returncode=0)
            installutils.kadmin_ktadd_export(
                'krbtgt/IPA2@IPA1', keytab, 'aes256-cts-hmac-sha1-96'
            )
        mock_kadmin.assert_called_once_with(
            f'ktadd -k {keytab} -e aes256-cts-hmac-sha1-96:normal '
            f'krbtgt/IPA2@IPA1'
        )

    def test_kadmin_modprinc_loadkeys_calls_kadmin(self, tmp_path):
        """kadmin_modprinc_loadkeys runs 'modprinc -loadkeys <path> <principal>'."""
        keytab = str(tmp_path / "import.keytab")
        with mock.patch.object(installutils, 'kadmin') as mock_kadmin:
            mock_kadmin.return_value = mock.MagicMock(returncode=0)
            installutils.kadmin_modprinc_loadkeys(
                'krbtgt/IPA2@IPA1', keytab
            )
        mock_kadmin.assert_called_once_with(
            f'modprinc -loadkeys {keytab} krbtgt/IPA2@IPA1'
        )


class TestIPADomainDetection:
    """Tests for IPA vs AD domain detection in TrustDomainInstance.retrieve_anonymously.

    Mocking strategy: patch ``ipaserver.dcerpc.net`` (the samba.net module
    object) so that ``net.Net().finddc()`` returns a synthetic netlogon result,
    and patch ``ipaserver.dcerpc.ldap_initialize`` so that the LDAP rootDSE
    search returns a controlled dict.  No real Samba or python-ldap bindings
    are required.
    """

    def _make_netlogon_result(self):
        """Return a minimal MagicMock that satisfies retrieve_anonymously."""
        r = mock.MagicMock()
        r.domain_name = 'EXAMPLE'
        r.dns_domain = 'example.com'
        r.forest = 'example.com'
        r.domain_uuid = 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
        r.pdc_dns_name = 'server.example.com'
        r.pdc_name = 'SERVER'
        r.server_type = 0
        return r

    def test_ipa_domain_sets_is_ipa_true(self):
        """retrieve_anonymously sets info['is_ipa']=True when ipaDomainLevel is present."""
        from ipaserver import dcerpc
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        # rootDSE without defaultnamingcontext so SID lookup is skipped;
        # ipaDomainLevel present → IPA partner.
        rootdse = {'ipaDomainLevel': ['1']}
        mock_conn = mock.MagicMock()
        mock_conn.search_s.return_value = [('', rootdse)]
        with mock.patch.object(dcerpc, 'net') as mock_net_mod, \
             mock.patch.object(dcerpc, 'ldap_initialize',
                               return_value=mock_conn):
            mock_net_mod.Net.return_value.finddc.return_value = nl_result
            td.retrieve_anonymously('server.example.com')
        assert td.info.get('is_ipa') is True

    def test_ad_domain_sets_is_ipa_false(self):
        """retrieve_anonymously sets info['is_ipa']=False when ipaDomainLevel is absent."""
        from ipaserver import dcerpc
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        # rootDSE without ipaDomainLevel → AD partner.
        rootdse = {'dnsHostName': ['addc.example.com']}
        mock_conn = mock.MagicMock()
        mock_conn.search_s.return_value = [('', rootdse)]
        with mock.patch.object(dcerpc, 'net') as mock_net_mod, \
             mock.patch.object(dcerpc, 'ldap_initialize',
                               return_value=mock_conn):
            mock_net_mod.Net.return_value.finddc.return_value = nl_result
            td.retrieve_anonymously('addc.example.com')
        assert td.info.get('is_ipa') is False

    def test_ipa_domain_sid_derived_from_admin_nt_sid(self):
        """For IPA partners, domain SID is admin ipaNTSecurityIdentifier minus the RID."""
        from ipaserver import dcerpc
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        rootdse = {
            'defaultnamingcontext': ['DC=example,DC=com'],
            'ipaDomainLevel': ['1'],
            'dnsHostName': ['server.example.com'],
        }
        admin_entry = {
            'ipaNTSecurityIdentifier': ['S-1-5-21-111-222-333-500'],
        }
        mock_conn = mock.MagicMock()
        mock_conn.search_s.side_effect = [
            [('', rootdse)],                                   # rootDSE
            [('cn=admin,dc=example,dc=com', admin_entry)],     # admin SID lookup
        ]
        with mock.patch.object(dcerpc, 'net') as mock_net_mod, \
             mock.patch.object(dcerpc, 'ldap_initialize',
                               return_value=mock_conn):
            mock_net_mod.Net.return_value.finddc.return_value = nl_result
            td.retrieve_anonymously('server.example.com')
        assert td.info['is_ipa'] is True
        assert td.info['sid'] == 'S-1-5-21-111-222-333'

    def test_ipa_domain_sid_fallback_on_ldap_error(self):
        """For IPA partners, if admin SID lookup raises LDAPError, fall back to parse_naming_context."""
        from ipaserver import dcerpc
        import ldap as _ldap
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        rootdse = {
            'defaultnamingcontext': ['<SID=S-1-5-21-111-222-333>DC=example,DC=com'],
            'ipaDomainLevel': ['1'],
            'dnsHostName': ['server.example.com'],
        }
        mock_conn = mock.MagicMock()
        mock_conn.search_s.side_effect = [
            [('', rootdse)],                               # rootDSE
            _ldap.LDAPError("Connection failed"),          # admin SID lookup raises error
        ]
        with mock.patch.object(dcerpc, 'net') as mock_net_mod, \
             mock.patch.object(dcerpc, 'ldap_initialize',
                               return_value=mock_conn):
            mock_net_mod.Net.return_value.finddc.return_value = nl_result
            td.retrieve_anonymously('server.example.com')
        assert td.info['is_ipa'] is True
        assert td.info['sid'] == 'S-1-5-21-111-222-333'

    def test_ipa_domain_sid_fallback_on_empty_ipa_nt_sid(self):
        """For IPA partners, if ipaNTSecurityIdentifier is empty, fall back to parse_naming_context."""
        from ipaserver import dcerpc
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        rootdse = {
            'defaultnamingcontext': ['<SID=S-1-5-21-111-222-333>DC=example,DC=com'],
            'ipaDomainLevel': ['1'],
            'dnsHostName': ['server.example.com'],
        }
        admin_entry = {}  # No ipaNTSecurityIdentifier key
        mock_conn = mock.MagicMock()
        mock_conn.search_s.side_effect = [
            [('', rootdse)],                                   # rootDSE
            [('cn=admin,dc=example,dc=com', admin_entry)],     # admin lookup returns empty dict
        ]
        with mock.patch.object(dcerpc, 'net') as mock_net_mod, \
             mock.patch.object(dcerpc, 'ldap_initialize',
                               return_value=mock_conn):
            mock_net_mod.Net.return_value.finddc.return_value = nl_result
            td.retrieve_anonymously('server.example.com')
        assert td.info['is_ipa'] is True
        assert td.info['sid'] == 'S-1-5-21-111-222-333'


class TestIPATrustDiscovery:
    """Tests for IPATrustDiscovery LDAP-based partner detection."""

    def _make_discovery(self, realm='IPA2.EXAMPLE', server=None):
        from ipaserver.plugins.ipa_trust_native import IPATrustDiscovery
        return IPATrustDiscovery(realm=realm, server=server)

    def test_discover_returns_domain_info_for_ipa_partner(self):
        """discover() returns dict with realm, domain, hostname, sid for IPA partner."""
        from ipaserver.plugins.ipa_trust_native import IPATrustDiscovery

        mock_td = mock.MagicMock()
        mock_td.info = {
            'is_ipa': True,
            'dns_domain': 'ipa2.example',
            'dns_hostname': 'server.ipa2.example',
            'sid': 'S-1-5-21-111-222-333',
            'name': 'IPA2EXAMPLE',
        }

        with mock.patch(
            'ipaserver.plugins.ipa_trust_native.TrustDomainInstance'
        ) as MockTD:
            MockTD.return_value = mock_td
            disc = self._make_discovery(server='server.ipa2.example')
            result = disc.discover()

        assert result['realm'] == 'IPA2.EXAMPLE'
        assert result['domain'] == 'ipa2.example'
        assert result['hostname'] == 'server.ipa2.example'
        assert result['sid'] == 'S-1-5-21-111-222-333'
        assert result['is_ipa'] is True

    def test_discover_raises_for_non_ipa_partner(self):
        """discover() raises ValidationError when partner is not IPA."""
        from ipaserver.plugins.ipa_trust_native import IPATrustDiscovery
        from ipalib import errors

        mock_td = mock.MagicMock()
        mock_td.info = {
            'is_ipa': False,
            'dns_domain': 'ad.example',
            'dns_hostname': 'dc.ad.example',
            'sid': 'S-1-5-21-999-888-777',
        }

        with mock.patch(
            'ipaserver.plugins.ipa_trust_native.TrustDomainInstance'
        ) as MockTD:
            MockTD.return_value = mock_td
            disc = self._make_discovery(server='dc.ad.example')
            with pytest.raises(errors.ValidationError) as exc_info:
                disc.discover()

        assert 'not an IPA domain' in str(exc_info.value)
