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
        """For IPA partners, if admin SID lookup raises LDAPError, sid falls back to empty string."""
        from ipaserver import dcerpc
        import ldap as _ldap
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        # IPA naming context: plain DC= DN without <SID=...> prefix
        rootdse = {
            'defaultnamingcontext': ['DC=ipa2,DC=example'],
            'ipaDomainLevel': ['1'],
            'dnsHostName': ['server.ipa2.example'],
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
            td.retrieve_anonymously('server.ipa2.example')
        assert td.info['is_ipa'] is True
        assert td.info['sid'] == ''

    def test_ipa_domain_sid_fallback_on_empty_ipa_nt_sid(self):
        """For IPA partners, if ipaNTSecurityIdentifier is empty, sid falls back to empty string."""
        from ipaserver import dcerpc
        td = dcerpc.TrustDomainInstance('LOCAL')
        nl_result = self._make_netlogon_result()
        # IPA naming context: plain DC= DN without <SID=...> prefix
        rootdse = {
            'defaultnamingcontext': ['DC=ipa2,DC=example'],
            'ipaDomainLevel': ['1'],
            'dnsHostName': ['server.ipa2.example'],
        }
        admin_entry = {}  # No ipaNTSecurityIdentifier key
        mock_conn = mock.MagicMock()
        mock_conn.search_s.side_effect = [
            [('', rootdse)],                                   # rootDSE
            [('cn=admin,dc=ipa2,dc=example', admin_entry)],    # admin lookup returns empty dict
        ]
        with mock.patch.object(dcerpc, 'net') as mock_net_mod, \
             mock.patch.object(dcerpc, 'ldap_initialize',
                               return_value=mock_conn):
            mock_net_mod.Net.return_value.finddc.return_value = nl_result
            td.retrieve_anonymously('server.ipa2.example')
        assert td.info['is_ipa'] is True
        assert td.info['sid'] == ''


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


class TestIPATrustKexchange:
    """Tests for IPATrustKexchange native kadmin key exchange."""

    PARTNER_INFO = {
        'realm': 'IPA2.EXAMPLE',
        'domain': 'ipa2.example',
        'hostname': 'server.ipa2.example',
        'sid': 'S-1-5-21-111-222-333',
        'is_ipa': True,
        'oidc_endpoint': None,
    }

    def _make_kexchange(self):
        from ipaserver.plugins.ipa_trust_native import IPATrustKexchange
        return IPATrustKexchange(
            local_realm='IPA1.EXAMPLE',
            partner_info=self.PARTNER_INFO,
            admin_principal='admin@IPA2.EXAMPLE',
            admin_password='Secret123!',
        )

    def test_exchange_keys_creates_local_cross_realm_principal(self):
        """exchange_keys() syncs krbtgt/LOCAL@PARTNER with identical key to both KDCs."""
        from ipaserver.install import installutils

        kex = self._make_kexchange()

        with mock.patch.object(kex, '_kinit_remote_admin'), \
             mock.patch.object(installutils, 'kadmin_addprinc') as mock_add, \
             mock.patch.object(installutils, 'kadmin_ktadd_export') as mock_exp, \
             mock.patch.object(installutils, 'kadmin_modprinc_loadkeys'), \
             mock.patch.object(kex, '_remote_kadmin_addprinc') as mock_remote_add, \
             mock.patch.object(kex, '_remote_kadmin_ktadd_export') as mock_remote_exp, \
             mock.patch.object(kex, '_remote_kadmin_modprinc_loadkeys'):

            mock_exp.return_value = mock.MagicMock(returncode=0)
            mock_remote_exp.return_value = b''  # keytab bytes

            kex.exchange_keys(bidirectional=False)

        # Inbound principal: krbtgt/LOCAL@PARTNER (IPA1 is local, IPA2 is partner)
        # LOCAL generates the key, REMOTE gets the same key imported.
        mock_add.assert_called_with('krbtgt/IPA1.EXAMPLE@IPA2.EXAMPLE')
        mock_remote_add.assert_called_with('krbtgt/IPA1.EXAMPLE@IPA2.EXAMPLE')

    def test_exchange_keys_bidirectional_creates_both_directions(self):
        """exchange_keys(bidirectional=True) creates principals for both directions."""
        from ipaserver.install import installutils

        kex = self._make_kexchange()

        with mock.patch.object(kex, '_kinit_remote_admin'), \
             mock.patch.object(installutils, 'kadmin_addprinc') as mock_add, \
             mock.patch.object(installutils, 'kadmin_ktadd_export'), \
             mock.patch.object(installutils, 'kadmin_modprinc_loadkeys'), \
             mock.patch.object(kex, '_remote_kadmin_addprinc'), \
             mock.patch.object(kex, '_remote_kadmin_ktadd_export') as mock_rexp, \
             mock.patch.object(kex, '_remote_kadmin_modprinc_loadkeys'):

            mock_rexp.return_value = b''
            kex.exchange_keys(bidirectional=True)

        added = [call.args[0] for call in mock_add.call_args_list]
        assert 'krbtgt/IPA2.EXAMPLE@IPA1.EXAMPLE' in added
        assert 'krbtgt/IPA1.EXAMPLE@IPA2.EXAMPLE' in added

    def test_remote_kadmin_uses_gssapi(self):
        """_remote_kadmin_addprinc authenticates with Kerberos (not password) to remote."""
        kex = self._make_kexchange()
        with mock.patch('subprocess.run') as mock_run:
            mock_run.return_value = mock.MagicMock(returncode=0, stdout=b'', stderr=b'')
            with mock.patch.object(kex, '_kinit_remote_admin'):
                kex._remote_kadmin_addprinc('krbtgt/IPA1.EXAMPLE@IPA2.EXAMPLE')

        call_args = mock_run.call_args[0][0]
        # Must connect to remote kadmin (not local)
        assert 'kadmin' in call_args[0]
        assert '-s' in call_args  # explicit server
        assert 'server.ipa2.example' in call_args

    def test_remote_kadmin_raises_on_non_zero_exit(self):
        """_remote_kadmin raises RemoteRetrieveError when kadmin exits non-zero."""
        from ipalib import errors
        kex = self._make_kexchange()
        with mock.patch('subprocess.run') as mock_run:
            mock_run.return_value = mock.MagicMock(
                returncode=1,
                stdout=b'',
                stderr=b'kadmin: Insufficient access',
            )
            with pytest.raises(errors.RemoteRetrieveError):
                kex._remote_kadmin('addprinc -randkey test@REALM')


class TestIPATrustLDAPWriter:
    """Tests for IPATrustLDAPWriter LDAP entry creation."""

    PARTNER_INFO = {
        'realm': 'IPA2.EXAMPLE',
        'domain': 'ipa2.example',
        'hostname': 'server.ipa2.example',
        'sid': 'S-1-5-21-111-222-333',
        'is_ipa': True,
        'oidc_endpoint': None,
    }

    def _make_writer(self, partner_info=None):
        from ipaserver.plugins.ipa_trust_native import IPATrustLDAPWriter
        mock_api = mock.MagicMock()
        mock_api.env.container_trusts = 'cn=trusts'
        mock_api.env.basedn = 'dc=ipa1,dc=example'
        return IPATrustLDAPWriter(
            api=mock_api,
            partner_info=partner_info or self.PARTNER_INFO,
        )

    def test_write_trust_entry_sets_required_attributes(self):
        """write_trust_entry creates LDAP entry with ipaNTTrustedDomain attrs."""
        writer = self._make_writer()
        mock_ldap = mock.MagicMock()
        mock_ldap.make_dn.return_value = 'cn=ipa2.example,cn=ad,cn=trusts,dc=ipa1,dc=example'

        # Capture the attrs dict passed to make_entry; return it as the entry
        def make_entry_side_effect(dn, attrs):
            return attrs

        mock_ldap.make_entry.side_effect = make_entry_side_effect

        writer.write_trust_entry(
            ldap=mock_ldap,
            direction=3,  # bidirectional
            trust_secret_blob=b'\x00\x01',
        )

        # The entry passed to add_entry is what was returned by make_entry
        call_entry = mock_ldap.add_entry.call_args[0][0]
        assert b'ipaNTTrustedDomain' in call_entry['objectclass']
        assert call_entry['ipanttrusttype'] == ['2']
        assert call_entry['ipanttrustdirection'] == ['3']
        assert call_entry['ipanttrusteddomainsid'] == ['S-1-5-21-111-222-333']
        assert call_entry['ipanttrustpartner'] == ['ipa2.example']

    def test_write_trust_entry_netbios_from_realm(self):
        """Flat NetBIOS name derived from realm by stripping dots."""
        writer = self._make_writer()
        mock_ldap = mock.MagicMock()
        mock_ldap.make_dn.return_value = 'cn=ipa2.example,cn=trusts'

        def make_entry_side_effect(dn, attrs):
            return attrs

        mock_ldap.make_entry.side_effect = make_entry_side_effect

        writer.write_trust_entry(
            ldap=mock_ldap, direction=1, trust_secret_blob=b''
        )

        call_entry = mock_ldap.add_entry.call_args[0][0]
        # IPA2.EXAMPLE -> first label 'IPA2', truncated to 15 chars
        assert call_entry['ipantflatname'] == ['IPA2']

    def test_write_trust_entry_includes_oidc_endpoint_when_present(self):
        """OIDC endpoint is added to entry if present in partner_info."""
        partner_info = self.PARTNER_INFO.copy()
        partner_info['oidc_endpoint'] = 'https://ipa2.example/.well-known/openid-configuration'
        writer = self._make_writer(partner_info=partner_info)
        mock_ldap = mock.MagicMock()
        mock_ldap.make_dn.return_value = 'cn=ipa2.example,cn=ad,cn=trusts,dc=ipa1,dc=example'

        def make_entry_side_effect(dn, attrs):
            return attrs

        mock_ldap.make_entry.side_effect = make_entry_side_effect

        writer.write_trust_entry(
            ldap=mock_ldap, direction=2, trust_secret_blob=b'secret'
        )

        call_entry = mock_ldap.add_entry.call_args[0][0]
        assert 'ipaoidcfederationendpoint' in call_entry
        assert call_entry['ipaoidcfederationendpoint'] == [
            'https://ipa2.example/.well-known/openid-configuration'
        ]

    def test_write_trust_entry_omits_oidc_endpoint_when_absent(self):
        """OIDC endpoint is not added to entry if absent from partner_info."""
        writer = self._make_writer()
        mock_ldap = mock.MagicMock()
        mock_ldap.make_dn.return_value = 'cn=ipa2.example,cn=ad,cn=trusts,dc=ipa1,dc=example'

        def make_entry_side_effect(dn, attrs):
            return attrs

        mock_ldap.make_entry.side_effect = make_entry_side_effect

        writer.write_trust_entry(
            ldap=mock_ldap, direction=2, trust_secret_blob=b'secret'
        )

        call_entry = mock_ldap.add_entry.call_args[0][0]
        assert 'ipaoidcfederationendpoint' not in call_entry

    def test_write_trust_entry_auth_blobs(self):
        """Trust auth blobs are stored in ipaNTTrustAuthIncoming/Outgoing."""
        writer = self._make_writer()
        mock_ldap = mock.MagicMock()
        mock_ldap.make_dn.return_value = 'cn=ipa2.example,cn=ad,cn=trusts,dc=ipa1,dc=example'
        secret = b'encrypted_trust_secret_123'

        def make_entry_side_effect(dn, attrs):
            return attrs

        mock_ldap.make_entry.side_effect = make_entry_side_effect

        writer.write_trust_entry(
            ldap=mock_ldap, direction=3, trust_secret_blob=secret
        )

        call_entry = mock_ldap.add_entry.call_args[0][0]
        assert call_entry['ipanttrustauthincoming'] == [secret]
        assert call_entry['ipanttrustauthoutgoing'] == [secret]


class TestExecuteIPA:
    """Integration test for trust_add.execute_ipa() dispatch."""

    def test_execute_ipa_bypasses_samba_check(self):
        """trust_add.execute() with --type=ipa skips verify_samba_component_presence."""
        from ipaserver.plugins import trust as trust_plugin

        mock_api = mock.MagicMock()
        mock_api.env.realm = 'IPA1.EXAMPLE'
        mock_api.env.domain = 'ipa1.example'
        mock_api.env.container_trusts = 'cn=trusts'
        mock_api.env.basedn = 'dc=ipa1,dc=example'

        # execute_ipa() raises after returning so we capture mocks before
        # execute() runs the post-dispatch block (find_entries etc.).
        # We stop execution after dispatch by having execute_ipa raise a
        # sentinel exception, then verify the mock assertions.
        class _Sentinel(Exception):
            pass

        with mock.patch.object(
            trust_plugin, 'verify_samba_component_presence'
        ) as mock_samba_check, \
        mock.patch.object(
            trust_plugin.trust_add, 'execute_ipa',
            side_effect=_Sentinel("dispatch confirmed")
        ) as mock_exec_ipa, \
        mock.patch.object(
            trust_plugin.trust_add, 'validate_options', return_value=True
        ), \
        mock.patch.object(
            trust_plugin.trust_add, 'validate_range',
            return_value=(None, 'range_name', 'S-1-5-21-111')
        ):
            cmd = trust_plugin.trust_add(mock_api)
            # Simulate execute() with trust_type=ipa; expect sentinel after dispatch
            with pytest.raises(_Sentinel):
                cmd.execute('ipa2.example', trust_type='ipa',
                            realm_admin='admin@IPA2.EXAMPLE',
                            realm_passwd='Secret123!')

        mock_samba_check.assert_not_called()
        mock_exec_ipa.assert_called_once()
