# Authors:
#     Amy Ralph <afarley@redhat.com>
#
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

"""
Native IPA-to-IPA trust: discovery, key exchange, and LDAP entry creation.

Replaces the Samba DCE-RPC path for --type=ipa trust establishment.
Requires MIT Kerberos >= 1.20 for kadmin modprinc -loadkeys.
"""

import logging
# os, subprocess, tempfile used by IPATrustKexchange (Task 4)
import os
import subprocess
import tempfile

from ipalib import _, errors
from ipaserver.dcerpc import TrustDomainInstance

logger = logging.getLogger(__name__)


class IPATrustDiscovery:
    """Discover a partner IPA domain via anonymous LDAP.

    Args:
        realm: Partner Kerberos realm (e.g. 'IPA2.EXAMPLE')
        server: Optional explicit partner hostname. If None, discovered via DNS.
    """

    def __init__(self, realm, server=None):
        """
        Args:
            realm: Partner Kerberos realm (e.g. 'IPA2.EXAMPLE')
            server: Optional explicit partner hostname. If None, realm lowercased is used.
        """
        self.realm = realm.upper()
        self.server = server

    def discover(self):
        """Connect to partner LDAP and read domain information.

        Returns:
            dict with keys: realm, domain, hostname, sid, is_ipa,
            oidc_endpoint (may be None)

        Raises:
            errors.ValidationError: if partner is not an IPA domain
            errors.NotFound: if partner cannot be reached
        """
        # Use TrustDomainInstance.retrieve_anonymously to get domain info
        # from rootDSE LDAP query (including is_ipa detection)
        td = TrustDomainInstance('')
        hostname = self.server or self.realm.lower()

        try:
            td.retrieve_anonymously(hostname)
        except Exception as e:
            raise errors.NotFound(
                name=_('IPA partner domain'),
                reason=_("Cannot reach partner domain '%(realm)s': %(err)s")
                % {'realm': self.realm, 'err': str(e)}
            )

        if not td.info.get('is_ipa', False):
            raise errors.ValidationError(
                name=_('trust type'),
                error=_(
                    "Domain '%(realm)s' is not an IPA domain. "
                    "Use --type=ad to establish Active Directory trust."
                ) % {'realm': self.realm}
            )

        return {
            'realm': self.realm,
            'domain': td.info.get('dns_domain', self.realm.lower()),
            'hostname': td.info.get('dns_hostname', hostname),
            'sid': td.info.get('sid', ''),
            'is_ipa': True,
            'oidc_endpoint': td.info.get('oidc_endpoint', None),
        }


class IPATrustKexchange:
    """Exchange cross-realm Kerberos keys between local and partner IPA KDC.

    Uses kadmin.local for local KDB operations and remote kadmin (port 749,
    authenticated via Kerberos) for partner KDB operations. Avoids string-
    to-key re-derivation by using modprinc -loadkeys (MIT krb5 >= 1.20).

    Args:
        local_realm: Local IPA realm (e.g. 'IPA1.EXAMPLE')
        partner_info: Dict from IPATrustDiscovery.discover()
        admin_principal: Partner admin principal (e.g. 'admin@IPA2.EXAMPLE')
        admin_password: Partner admin password (used only for kinit)
    """

    def __init__(self, local_realm, partner_info, admin_principal,
                 admin_password):
        self.local_realm = local_realm.upper()
        self.partner_realm = partner_info['realm'].upper()
        self.partner_hostname = partner_info['hostname']
        self.admin_principal = admin_principal
        self.admin_password = admin_password
        # Populated by _kinit_remote_admin(); cleaned up by _cleanup_ccache()
        self._ccache_file = None

    def exchange_keys(self, bidirectional=False):
        """Establish cross-realm Kerberos principals with identical keys on both KDCs.

        Inbound (partner users access local resources):
          krbtgt/LOCAL@PARTNER — local generates key, synced to remote

        Outbound (local users access partner resources, only if bidirectional=True):
          krbtgt/PARTNER@LOCAL — remote generates key, synced to local

        Args:
            bidirectional: If True, establish both directions.
        """
        from ipaserver.install import installutils

        try:
            # Authenticate to partner kadmin once; reuse ticket for all ops.
            # Must be inside try so _cleanup_ccache() runs even if kinit fails.
            self._kinit_remote_admin()

            # Inbound: partner users access local resources.
            # Both KDCs must hold krbtgt/LOCAL@PARTNER with the identical key.
            # LOCAL is the resource realm and is the canonical key source.
            inbound_principal = (
                f'krbtgt/{self.local_realm}@{self.partner_realm}'
            )
            self._sync_principal_from_local(inbound_principal, installutils)

            if bidirectional:
                # Outbound: local users access partner resources.
                # Both KDCs must hold krbtgt/PARTNER@LOCAL with identical key.
                # PARTNER is the resource realm and is the canonical key source.
                outbound_principal = (
                    f'krbtgt/{self.partner_realm}@{self.local_realm}'
                )
                self._sync_principal_from_remote(outbound_principal, installutils)
        finally:
            self._cleanup_ccache()

    def _sync_principal_from_local(self, principal, installutils):
        """Create principal on LOCAL KDC, export key, import same key on REMOTE.

        Both KDCs end up holding the same key for this principal.
        LOCAL is the canonical key source.

        Args:
            principal: Kerberos principal name (same on both KDCs)
            installutils: ipaserver.install.installutils module
        """
        with tempfile.NamedTemporaryFile(
            suffix='.keytab', prefix='ipa_trust_local_', delete=True
        ) as kt_file:
            local_keytab = kt_file.name

            # Step 1: Create on local with random key.
            installutils.kadmin_addprinc(principal)

            # Step 2: Export local key to temp keytab.
            installutils.kadmin_ktadd_export(principal, local_keytab)

            # Step 3: Create on remote with a temporary random key.
            self._remote_kadmin_addprinc(principal)

            # Step 4: Import local key into remote → remote now holds same key.
            self._remote_kadmin_modprinc_loadkeys(principal, local_keytab)

        logger.info("Synced %s key from local to remote KDC", principal)

    def _sync_principal_from_remote(self, principal, installutils):
        """Create principal on REMOTE KDC, export key, import same key on LOCAL.

        Both KDCs end up holding the same key for this principal.
        REMOTE is the canonical key source.

        Args:
            principal: Kerberos principal name (same on both KDCs)
            installutils: ipaserver.install.installutils module
        """
        # Step 1: Create on remote with random key.
        self._remote_kadmin_addprinc(principal)

        # Step 2: Export remote key as bytes (kadmin writes keytab locally).
        remote_keytab_bytes = self._remote_kadmin_ktadd_export(principal)

        with tempfile.NamedTemporaryFile(
            suffix='.keytab', prefix='ipa_trust_remote_', delete=True
        ) as kt_file:
            kt_file.write(remote_keytab_bytes)
            kt_file.flush()

            # Step 3: Create on local with a temporary random key.
            installutils.kadmin_addprinc(principal)

            # Step 4: Import remote key into local → local now holds same key.
            installutils.kadmin_modprinc_loadkeys(principal, kt_file.name)

        logger.info("Synced %s key from remote to local KDC", principal)

    def _kinit_remote_admin(self):
        """Obtain a Kerberos ticket for the partner admin principal.

        Stores the ccache as a temp file (delete=False so it persists after
        the NamedTemporaryFile context).  Path is in self._ccache_file.name.
        Caller must invoke _cleanup_ccache() when finished.
        """
        # delete=False: ccache must outlive the NamedTemporaryFile context so
        # that subsequent _remote_kadmin() calls can still read it.
        self._ccache_file = tempfile.NamedTemporaryFile(
            suffix='.ccache', prefix='ipa_trust_', delete=False
        )
        ccache_path = self._ccache_file.name
        env = os.environ.copy()
        env['KRB5CCNAME'] = f'FILE:{ccache_path}'

        result = subprocess.run(
            ['kinit', '-c', f'FILE:{ccache_path}', self.admin_principal],
            input=self.admin_password.encode(),
            capture_output=True,
            env=env,
        )
        if result.returncode != 0:
            raise errors.ACIError(
                info=_(
                    "Failed to authenticate as %(principal)s to partner KDC:"
                    " %(err)s"
                ) % {
                    'principal': self.admin_principal,
                    'err': result.stderr.decode(errors='replace'),
                }
            )

    def _cleanup_ccache(self):
        """Remove the temporary Kerberos ccache file."""
        if self._ccache_file is None:
            return
        ccache_path = self._ccache_file.name
        try:
            if os.path.exists(ccache_path):
                os.unlink(ccache_path)
        except OSError:
            pass
        finally:
            self._ccache_file = None

    def _remote_kadmin(self, command):
        """Run a kadmin command against the partner KDC.

        Uses the ccache from _kinit_remote_admin() for GSSAPI authentication.
        kadmin is the MIT network kadmin client; it talks to port 749 on the
        remote host but writes any keytab output to the local filesystem.

        Args:
            command: kadmin command string, e.g. 'addprinc -randkey foo@BAR'

        Returns:
            subprocess.CompletedProcess

        Raises:
            errors.RemoteRetrieveError: if kadmin exits non-zero.
        """
        env = os.environ.copy()
        if self._ccache_file is not None:
            env['KRB5CCNAME'] = f'FILE:{self._ccache_file.name}'

        result = subprocess.run(
            ['kadmin', '-s', self.partner_hostname, '-q', command],
            capture_output=True,
            env=env,
        )
        if result.returncode != 0:
            raise errors.RemoteRetrieveError(
                reason=_(
                    "Remote kadmin command '%(cmd)s' failed on %(host)s:"
                    " %(err)s"
                ) % {
                    'cmd': command,
                    'host': self.partner_hostname,
                    'err': result.stderr.decode(errors='replace'),
                }
            )
        return result

    def _remote_kadmin_addprinc(self, principal):
        """Create a principal with random key on the partner KDC."""
        self._remote_kadmin(f'addprinc -randkey {principal}')

    def _remote_kadmin_ktadd_export(self, principal,
                                    etype='aes256-cts-hmac-sha1-96'):
        """Export a principal's raw key from the partner KDC.

        kadmin runs locally and talks to the remote KDC over the network; the
        keytab file is written to the local filesystem at the path given in the
        ktadd command.  We use a temp file so it is cleaned up automatically.

        Args:
            principal: Kerberos principal name.
            etype: Encryption type string.

        Returns:
            bytes: raw keytab content.
        """
        with tempfile.NamedTemporaryFile(
            suffix='.keytab', prefix='ipa_trust_export_', delete=True
        ) as kt_file:
            self._remote_kadmin(
                f'ktadd -k {kt_file.name} -e {etype}:normal {principal}'
            )
            # File is still open (delete=True keeps it until __exit__);
            # read it before the context manager deletes it.
            with open(kt_file.name, 'rb') as fh:
                return fh.read()

    def _remote_kadmin_modprinc_loadkeys(self, principal, local_keytab_path):
        """Import a keytab's raw key into a partner KDC principal.

        kadmin runs locally and sends the key material to the remote KDC via
        the kadmin protocol (the keytab itself stays on the local machine).

        Args:
            principal: Target principal on the partner KDC.
            local_keytab_path: Absolute path to the local keytab file.
        """
        self._remote_kadmin(
            f'modprinc -loadkeys {local_keytab_path} {principal}'
        )


class IPATrustLDAPWriter:
    """Create the IPA LDAP trust entry for an IPA-to-IPA trust.

    Writes to cn=DOMAIN,cn=ad,cn=trusts,<basedn> without needing a Samba TDO.
    The trust entry is the source of truth for IPA's KDB plugin cross-realm
    key handling (ipaNTTrustAuthIncoming/Outgoing) and for SSSD user lookup.

    Args:
        api: IPA API object (provides env.container_trusts, env.basedn)
        partner_info: Dict from IPATrustDiscovery.discover()
    """

    # ipaNTTrustType values:
    # 1 = NT4 downlevel (NT 4.0 workgroup)
    # 2 = uplevel (Active Directory / MIT Kerberos)
    # Using 2 for IPA-to-IPA (both are Kerberos-native)
    TRUST_TYPE_UPLEVEL = '2'

    # ipaNTTrustAttributes: FOREST_TRANSITIVE = 8
    TRUST_ATTR_FOREST_TRANSITIVE = '8'

    def __init__(self, api, partner_info):
        self.api = api
        self.partner_info = partner_info

    def write_trust_entry(self, ldap, direction, trust_secret_blob):
        """Create the cn=PARTNER,cn=ad,cn=trusts LDAP entry.

        Args:
            ldap: IPA ldap2 backend connection
            direction: Trust direction int (1=inbound, 2=outbound, 3=bidirectional)
            trust_secret_blob: Encrypted trust auth blob (ipaNTTrustAuthIncoming)

        Returns:
            DN of the created entry
        """
        domain = self.partner_info['domain']
        realm = self.partner_info['realm']
        sid = self.partner_info['sid']

        # NetBIOS name: realm without dots, truncated to 15 chars
        flatname = realm.replace('.', '')[:15]

        dn = ldap.make_dn(
            'cn={domain},cn=ad,{container},{base}'.format(
                domain=domain,
                container=self.api.env.container_trusts,
                base=self.api.env.basedn,
            )
        )

        entry_attrs = ldap.make_entry(dn, {
            'objectclass': [b'ipaNTTrustedDomain', b'ipaIDObject', b'top'],
            'cn': [domain],
            'ipantflatname': [flatname],
            'ipanttrusteddomainsid': [sid],
            'ipanttrusttype': [self.TRUST_TYPE_UPLEVEL],
            'ipanttrustattributes': [self.TRUST_ATTR_FOREST_TRANSITIVE],
            'ipanttrustdirection': [str(direction)],
            'ipanttrustpartner': [domain],
            'ipanttrustauthincoming': [trust_secret_blob],
            'ipanttrustauthoutgoing': [trust_secret_blob],
        })

        # Add OIDC endpoint if discovered
        if self.partner_info.get('oidc_endpoint'):
            entry_attrs['ipaoidcfederationendpoint'] = [
                self.partner_info['oidc_endpoint']
            ]

        ldap.add_entry(entry_attrs)
        logger.info("Created trust LDAP entry for %s at %s", domain, dn)
        return dn
