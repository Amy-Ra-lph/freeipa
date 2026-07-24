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
