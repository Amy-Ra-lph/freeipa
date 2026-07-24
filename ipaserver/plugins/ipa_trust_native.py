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
        """Establish cross-realm Kerberos principals on both KDCs.

        Inbound direction (partner → local):
          krbtgt/PARTNER@LOCAL — local issues cross-realm TGTs into PARTNER.
          Same key is stored on both KDCs so the partner can validate it.

        Outbound direction (local → partner, only if bidirectional=True):
          krbtgt/LOCAL@PARTNER — partner issues cross-realm TGTs into LOCAL.
          Same key stored on both KDCs.

        Args:
            bidirectional: If True, establish both directions.
        """
        from ipaserver.install import installutils

        # Authenticate to partner kadmin once; reuse ticket for all remote ops.
        self._kinit_remote_admin()

        try:
            # Direction: local issues cross-realm TGTs toward partner.
            # Both KDCs must hold krbtgt/PARTNER@LOCAL with identical key.
            self._setup_direction(
                local_principal=(
                    f'krbtgt/{self.partner_realm}@{self.local_realm}'
                ),
                remote_principal=(
                    f'krbtgt/{self.partner_realm}@{self.local_realm}'
                ),
                installutils=installutils,
            )

            if bidirectional:
                # Direction: partner issues cross-realm TGTs toward local.
                # Both KDCs must hold krbtgt/LOCAL@PARTNER with identical key.
                self._setup_direction(
                    local_principal=(
                        f'krbtgt/{self.local_realm}@{self.partner_realm}'
                    ),
                    remote_principal=(
                        f'krbtgt/{self.local_realm}@{self.partner_realm}'
                    ),
                    installutils=installutils,
                )
        finally:
            self._cleanup_ccache()

    def _setup_direction(self, local_principal, remote_principal, installutils):
        """Set up one cross-realm direction.

        Algorithm (prevents string-to-key re-derivation on either side):
          1. Create principal locally with random key.
          2. Export local key to a temp keytab.
          3. Create same principal on remote with random key.
          4. Export remote key; import it into local KDB (both now share key).
          5. Import local key into remote KDB (both now share the same key).

        The final state: both KDCs hold the same raw key for the principal,
        so cross-realm TGT validation succeeds without string-to-key issues.

        Args:
            local_principal: Principal name for local KDB operations.
            remote_principal: Principal name for remote KDB operations
                (same name as local_principal in current usage).
            installutils: ipaserver.install.installutils module reference.
        """
        # Outer context: local keytab deleted when block exits.
        with tempfile.NamedTemporaryFile(
            suffix='.keytab', prefix='ipa_trust_local_', delete=True
        ) as local_kt_file:
            local_keytab = local_kt_file.name

            # Step 1: Create principal locally with random key.
            installutils.kadmin_addprinc(local_principal)

            # Step 2: Export local key to keytab.
            installutils.kadmin_ktadd_export(local_principal, local_keytab)

            # Step 3: Create same principal on remote with random key.
            self._remote_kadmin_addprinc(remote_principal)

            # Step 4: Export remote key; import it into local KDB.
            remote_keytab_bytes = self._remote_kadmin_ktadd_export(
                remote_principal
            )
            with tempfile.NamedTemporaryFile(
                suffix='.keytab', prefix='ipa_trust_remote_', delete=True
            ) as remote_kt_file:
                remote_kt_file.write(remote_keytab_bytes)
                remote_kt_file.flush()
                installutils.kadmin_modprinc_loadkeys(
                    local_principal, remote_kt_file.name
                )

            # Step 5: Import local key into remote KDB.
            self._remote_kadmin_modprinc_loadkeys(remote_principal, local_keytab)

        logger.info(
            "Cross-realm key exchange complete for %s ↔ %s",
            local_principal, self.partner_hostname,
        )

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
