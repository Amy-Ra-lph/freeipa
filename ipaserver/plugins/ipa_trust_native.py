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
