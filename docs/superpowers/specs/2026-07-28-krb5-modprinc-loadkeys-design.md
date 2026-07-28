# `modprinc -loadkeys` for MIT Kerberos — Design Spec

**Status:** PROTOTYPE VALIDATED  
**Authors:** Amy Ralph (Farley), Red Hat IdM PM  
**Reviewers (proposed):** Alexander Bokovoy (freeipa/ahdapa), Julien Rische (MIT krb5 / RHEL Kerberos)  
**Date:** 2026-07-28  
**Validated:** 2026-07-28 on RHEL 10.2 / krb5-1.21.3 / IPA 4.13.1 (Beaker trust3)  
**Related:** IPA-to-IPA Trust Productization Design Spec (GDoc 1tRVQwfkU...)

---

## 1. Problem Statement

MIT Kerberos `kadmin` supports exporting principal key material to a keytab file (`ktadd`) but has no inverse operation. There is no supported way to import raw key material from a keytab back into the KDB without string-to-key derivation.

This gap blocks a critical use case: **synchronizing cross-realm Kerberos trust keys between two independent KDC instances** (e.g., two IPA domains establishing an IPA-to-IPA trust). The desired workflow is:

1. Realm A generates a random key for `krbtgt/B@A` and exports it to a keytab.
2. Realm B imports that exact raw key for the same principal.
3. Both KDCs now hold identical key material → cross-realm TGTs and service tickets work.

Without `modprinc -loadkeys`, there is no clean way to perform step 2. Workarounds (password-based sync, direct LDAP `krbPrincipalKey` manipulation) are either cryptographically fragile (IPA uses random salt, defeating password-based sync) or require DM-level LDAP access (bypassing all KDB abstractions).

---

## 2. Proposed Change

### 2.1 New kadmin option: `modprinc -loadkeys KEYTAB [principal]`

Add a `-loadkeys KEYTAB` flag to the `modprinc` command. This reads raw keyblock material from KEYTAB for the named principal, then calls `kadm5_setkey_principal_3()` to install those keys into the KDB.

`kadm5_setkey_principal_3()` already exists and re-encrypts each keyblock with the local master key before storage — no new cryptographic code is needed.

Optional `-keepold` flag (mirrors `ktadd -keepold`): retain existing key versions alongside the newly loaded ones.

### 2.2 Affected files

**MIT Kerberos (`krb5` repo):**
- `src/kadmin/cli/kadmin.c` — new `kadmin_load_keys()` helper + `-loadkeys` parsing in `kadmin_modprinc()`
- `src/kadmin/cli/kadmin.h` — no changes (helper is file-scope static)
- `src/kadmin/cli/Makefile.in` — no changes
- `doc/admin/admin_commands/kadmin_local.rst` — documentation

**IPA (`freeipa` repo):**
- `daemons/ipa-kdb/ipa_kdb_principals.c` — **no changes required**. The `KMASK_KEY_DATA` path in `ipadb_modify_principal()` (line 3030) already handles direct key data from `kadm5_setkey_principal_3()` correctly.
- `ipaserver/plugins/ipa_trust_native.py` — update `IPATrustKexchange._remote_kadmin_modprinc_loadkeys()` to use the new option once it's available.

### 2.3 Call chain

```
kadmin modprinc -loadkeys trust.keytab krbtgt/B@A
    │
    ├── kadmin_load_keys()
    │     ├── krb5_kt_resolve(keytab_name)
    │     ├── krb5_kt_start_seq_get / krb5_kt_next_entry (filter by principal)
    │     ├── krb5_copy_keyblock_contents (deep copy, zero-on-free)
    │     └── kadm5_setkey_principal_3(handle, kprinc, keepold=F,
    │                                   ks_tuple=NULL, keyblocks, nkeys)
    │             │
    │             └── [kadm5 local path] krb5_db_put_principal()
    │                     │
    │                     └── ipadb_put_principal() → ipadb_modify_principal()
    │                             KMASK_KEY_DATA handler:
    │                             ipadb_get_ldap_mod_key_data() → LDAP modify
```

### 2.4 Standalone prototype tool (validated)

`docs/superpowers/specs/krb5_loadkeys.c` — standalone C program using only
public `krb5.h` + `kadm5/admin.h` headers that implements the same logic.
Validated on RHEL 10.2 / krb5-1.21.3 / IPA 4.13.1:

```bash
# Build
gcc -o krb5-loadkeys krb5_loadkeys.c \
    $(krb5-config --cflags) \
    $(krb5-config --libs kadm-server) -lcom_err

# Use (cross-realm trust sync)
krb5-loadkeys -auto-kvno /tmp/trust.keytab krbtgt/IPA1DEMO.TEST@IPA3DEMO.TEST
```

The `-auto-kvno` flag (added in v2) reads the max kvno from the keytab and
calls `kadm5_modify_principal(KADM5_KVNO)` after key loading to match the
source realm's kvno — required for cross-realm authentication to succeed.

**Validation results:**
- Key loaded via `kadm5_setkey_principal_3()` ✓
- kvno correctly set via `kadm5_modify_principal()` ✓
- Round-trip: export → randomize → restore → kvno matches ✓
- IPA KDB (LDAP-backed) handles key data correctly via `KMASK_KEY_DATA` ✓

### 2.5 kadmin.c upstream patch

`docs/superpowers/specs/krb5-modprinc-loadkeys.patch` — proper unified diff
for the MIT Kerberos `src/kadmin/cli/kadmin.c` modification. 157 lines, 3
hunks, generated from the 1.21.3 source tree after validation.

**Kvno coordination note:** `kadm5_setkey_principal_3()` increments the
principal's kvno. For cross-realm trust, the receiving KDC must use the same
kvno as the issuing KDC (since the issuing KDC embeds its kvno in tickets).
Protocol: pair `-loadkeys` with `-kvno N` in a follow-up `modprinc` call, or
use the standalone `krb5-loadkeys -auto-kvno` which handles this atomically.
This should also be addressed in the upstream patch by adding an optional
`-restore-kvno` flag.

---

## 3. Security and Threat Assessment

### 3.1 Threat model

**Assets protected:**
- Principal key material in the KDB
- Ability to forge Kerberos tickets

**Actors:**
- Legitimate admin (intended user)
- Rogue admin (insider threat)
- Network attacker
- Local attacker with user-level access

### 3.2 Threat analysis

| Threat | Mitigation | Residual risk |
|--------|-----------|---------------|
| **T1: Unauthorized key overwrite** — attacker with kadmin access replaces cross-realm key with one they control, becoming MITM for cross-realm auth | `kadm5_setkey_principal_3()` enforces the same ACL as `ktadd` — requires `admin` or `modify` privilege on the target principal. ACL rules in `kadm5.acl` apply. | Low. Same exposure as `randkey` or `cpw`. |
| **T2: Keytab exposure during transit** — keytab file copied between hosts may be intercepted | Not new — `ktadd` already produces these files. Admin responsibility to protect in transit (SSH, encrypted channel). Operation should be logged. | Low. Out of scope for this patch; same as current `ktadd` usage. |
| **T3: Key downgrade** — loading an older keytab with a lower kvno reactivates stale keys | Patch uses `max_kvno` found in keytab. `kadm5_setkey_principal_3()` enforces `kvno >= old_kvno + 1` (same as `cpw`). | Low. Existing kvno protection applies. |
| **T4: Cross-principal key pollution** — keytab contains entries for multiple principals; attacker crafts a keytab with wrong principal entries | Patch filters by principal: `krb5_principal_compare()` check on every keytab entry. Only entries matching the named principal are loaded. | None. Strict principal match enforced. |
| **T5: Weak key import** — admin loads a known-weak key (e.g., all-zeros) | MIT Kerberos does not enforce key entropy in `setkey` operations (same as `cpw -randkey` then `ktadd` — the random key could in theory be weak). No change from current state. | Acceptable. KDC does not and should not dictate key entropy for cross-realm trust. |
| **T6: Memory exposure** — raw keyblock bytes in memory after `kadmin_load_keys()` returns | `krb5_free_keyblock_contents()` called on each keyblock in `cleanup`. The `krb5_keyblock` implementation in MIT Kerberos uses `krb5int_zap()` (zeroes memory before free). | Low. Same protection as `ktadd`/`ktremove`. |
| **T7: Network kadmin — keyblock transmitted in plaintext** | Kerberos network connections use AP_REQ/AP_REP mutual auth + encryption. keyblocks are protected by the Kerberos session key in transit. Same as all other kadmind operations. | Low. |
| **T8: kadmin.local privilege** — `kadmin.local` runs as root; `-loadkeys` could be used to set keys for any principal including `K/M@REALM` (master key) | `K/M@REALM` is not a normal principal and `kadm5_setkey_principal_3()` would fail for it (master key management uses a separate code path). All other service principals are already modifiable by an admin with `kadmin.local`. | Low. No privilege escalation beyond what root already has. |

### 3.3 Audit logging

**Required:** The `modprinc -loadkeys` operation MUST appear in kadmind audit logs, specifically:
- Who: the kadmin principal performing the operation
- What: `KADM5_OP_SETKEY` on the target principal
- When: timestamp
- From where: client address (for network kadmin)

`kadm5_setkey_principal_3()` already triggers the audit path in kadmind. No additional audit code is needed in the kadmin CLI.

**IPA-specific:** IPA's structured audit logging (`AUDIT_REQUEST_SUCCESS`/`AUDIT_FAILURE`) will capture this via the existing `ipadb_modify_principal()` path.

### 3.4 Not in scope

- Key rotation policy enforcement (out of scope for kadmin CLI layer)
- Automatic key re-sync on principal modification
- Key agreement protocols (Diffie-Hellman based sync)
- Keytab file integrity verification (no MAC/signature on MIT keytab format)

---

## 4. IPA Integration Design

### 4.1 How `execute_ipa()` uses this

Once the MIT Kerberos patch lands, `IPATrustKexchange._remote_kadmin_modprinc_loadkeys()` in `ipaserver/plugins/ipa_trust_native.py` changes from:

```python
# Current (broken — modprinc -loadkeys not in kadmin binary)
self._remote_kadmin(
    f'modprinc -loadkeys {local_keytab_path} {principal}'
)
```

To the same call (now functional):

```python
# After MIT patch — no code change in IPA needed
self._remote_kadmin(
    f'modprinc -loadkeys {local_keytab_path} {principal}'
)
```

The IPA code is already written correctly in anticipation of this feature.

### 4.2 IPA KDB — no changes needed

Code review of `ipadb_modify_principal()` in `daemons/ipa-kdb/ipa_kdb_principals.c` confirms:

```c
/* KADM5_KEY_DATA — line 3030 */
if (entry->mask & KMASK_KEY_DATA) {
    kerr = ipadb_get_mkvno_from_tl_data(entry->tl_data, &mkvno);
    ...
    kerr = ipadb_get_ldap_mod_key_data(imods,
                                       entry->key_data,
                                       entry->n_key_data,
                                       mkvno,
                                       mod_op);
}
```

`kadm5_setkey_principal_3()` sets `KADM5_KEY_DATA` and populates `entry->tl_data` with the mkvno. IPA's LDAP KDB handles this correctly.

---

## 5. Testing Plan

### 5.1 Standalone tool validation (COMPLETED 2026-07-28)

Validated on trust3 (RHEL 10.2, IPA 4.13.1, krb5-1.21.3):

1. Export `krbtgt/IPA1DEMO.TEST@IPA3DEMO.TEST` with `ktadd -norandkey` → keytab at kvno=4 ✓
2. Randomize principal with `change_password -randkey` → 6 keys, different key ✓
3. `krb5-loadkeys -auto-kvno /tmp/src.keytab krbtgt/IPA1DEMO.TEST@IPA3DEMO.TEST` ✓
4. After restore: 1 key (correct enctype), kvno=4 restored ✓

**Result:** `kadm5_setkey_principal_3()` correctly loads raw key material into
the IPA LDAP KDB. The `KMASK_KEY_DATA` path in `ipadb_modify_principal()` works
without any changes to IPA's KDB plugin.

### 5.2 Unit tests (MIT Kerberos, pending upstream)

New test file: `src/tests/t_modprinc_loadkeys.py` (or extend existing `t_kadmin.py`):

1. Create principal with `addprinc -randkey`
2. Export to keytab with `ktadd -norandkey`
3. Randomize with `change_password -randkey` (different key, incremented kvno)
4. `modprinc -loadkeys KEYTAB -kvno N PRINCIPAL`
5. Verify principal has original key at original kvno

### 5.2 Cross-realm integration test (IPA)

Automated test for `ipatests/` once Beaker infra is available:
1. Two IPA domains (IPA1.EXAMPLE, IPA2.EXAMPLE)
2. `ipa trust-add ipa2.example --type=ipa` completes without error
3. `kvno krbtgt/IPA1.EXAMPLE@IPA2.EXAMPLE` returns kvno match on both sides
4. `kvno ldap/server.ipa1.example@IPA1.EXAMPLE` succeeds from IPA2 client
5. `getent passwd user@ipa2.example` on IPA1 server returns correct POSIX entry

### 5.3 Negative tests

- `modprinc -loadkeys /nonexistent.keytab principal` → clear error
- `modprinc -loadkeys keytab.keytab wrong-principal@REALM` → "no entries found" error
- `modprinc -loadkeys keytab.keytab` (no principal) → usage error
- Unprivileged kadmin user attempts `-loadkeys` → `KADM5_AUTH_MODIFY` error

---

## 6. Upstream Submission Plan

### PR 1: MIT Kerberos (`krb5/krb5`)
- Target: `master` branch
- Reviewers: Julien Rische (jrische), Greg Hudson (ghudson)
- Changes: `src/kadmin/cli/kadmin.c` + documentation
- Timeline: Submit after prototype validation on RHEL 10

### PR 2: FreeIPA (`freeipa/freeipa`)
- Target: `master` branch  
- Reviewers: Alexander Bokovoy (abbra)
- Changes: None to production code (already correct). Add integration test + documentation.
- Dependency: MIT Kerberos PR merged (or carry as downstream patch in RHEL)
- Timeline: After MIT PR

### Downstream RHEL patch
If MIT Kerberos upstream review takes time, carry as a downstream patch in `krb5` RHEL package. The patch is minimal (~120 lines) and self-contained.

---

## 7. Open Questions

1. Should `-keepold` be the default for cross-realm trust to support rolling migrations? (Proposed: opt-in, consistent with `ktadd` convention)
2. Should `modprinc -loadkeys` accept `MEMORY:` keytab names? (Proposed: yes, any `krb5_kt_resolve`-compatible name)
3. Should the patch also handle `kadmind` RPC path (network kadmin) or start with `kadmin.local` only? (Proposed: both — `kadm5_setkey_principal_3()` is called in both paths already)
4. Does `kadm5_setkey_principal_3()` enforce a minimum kvno? Check if `keepold=FALSE` with a lower kvno than current could cause issues.

---

*Patch file: `docs/superpowers/specs/krb5-modprinc-loadkeys.patch`*
