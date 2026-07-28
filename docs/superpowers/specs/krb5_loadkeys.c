/*
 * krb5-loadkeys v2 — Import raw key material from a keytab into a KDB principal.
 * Also sets the kvno to match the source keytab, which is required for
 * cross-realm trust synchronization.
 *
 * Usage: krb5-loadkeys [-keepold] [-set-kvno N] KEYTAB PRINCIPAL
 *
 * Without -set-kvno, the kvno is incremented by kadm5_setkey_principal_3().
 * With -set-kvno N, the kvno is additionally set to N via kadm5_modify_principal()
 * so that the receiving KDC uses the same kvno as the issuing KDC.
 *
 * Cross-realm trust sync protocol:
 *   # On realm A (key authority for krbtgt/B@A):
 *   kadmin.local -q "addprinc -randkey krbtgt/B@A"       # kvno=1
 *   kadmin.local -q "ktadd -norandkey -k trust.keytab krbtgt/B@A"
 *
 *   # Transfer trust.keytab to realm B, then:
 *   kadmin.local -q "addprinc -randkey krbtgt/B@A"       # kvno=1, different key
 *   krb5-loadkeys -set-kvno 1 trust.keytab krbtgt/B@A   # installs A's key at kvno=1
 *   # Both KDCs now have the same key at the same kvno.
 *
 * Build:
 *   gcc -o krb5-loadkeys krb5_loadkeys_v2.c \
 *       $(krb5-config --cflags) \
 *       $(krb5-config --libs kadm-server) -lcom_err
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <krb5.h>
#include <kadm5/admin.h>
#include <com_err.h>

#define PROG "krb5-loadkeys"

static void usage(void)
{
    fprintf(stderr,
        "Usage: %s [-keepold] [-set-kvno N] [-auto-kvno] KEYTAB PRINCIPAL\n"
        "\n"
        "  -keepold     Retain existing key versions alongside new ones\n"
        "  -set-kvno N  After loading, set the principal's active kvno to N\n"
        "  -auto-kvno   Set kvno to max kvno found in the keytab (recommended\n"
        "               for cross-realm trust sync where source kvno must match)\n"
        "\n"
        "Prototype of MIT Kerberos modprinc -loadkeys.\n"
        "Import raw key material from KEYTAB for PRINCIPAL into the local KDB\n"
        "via kadm5_setkey_principal_3(), which re-encrypts with the local master key.\n"
        "\n"
        "Without -set-kvno/-auto-kvno, the kvno is incremented by kadm5_setkey_principal_3.\n"
        "For cross-realm trust, the kvno on both KDCs must match; use -auto-kvno.\n",
        PROG);
}

int
main(int argc, char *argv[])
{
    krb5_error_code code;
    krb5_context ctx = NULL;
    krb5_principal princ = NULL;
    krb5_keytab keytab = NULL;
    krb5_kt_cursor cursor;
    krb5_keytab_entry entry;
    krb5_keyblock *keyblocks = NULL;
    void *kadm_handle = NULL;
    kadm5_config_params params;
    kadm5_principal_ent_rec mod_ent;
    int nkeys = 0, capacity = 0, i;
    int max_kvno = 0;
    krb5_boolean cursor_valid = FALSE;
    krb5_boolean keepold = FALSE;
    krb5_boolean auto_kvno = FALSE;
    int target_kvno = -1;        /* -1 means: don't explicitly set kvno */
    char *princ_name, *keytab_name;
    int arg = 1;
    char *realm = NULL;

    /* Parse flags */
    while (arg < argc) {
        if (strcmp(argv[arg], "-keepold") == 0) {
            keepold = TRUE;
            arg++;
        } else if (strcmp(argv[arg], "-auto-kvno") == 0) {
            auto_kvno = TRUE;
            arg++;
        } else if (strcmp(argv[arg], "-set-kvno") == 0) {
            if (arg + 1 >= argc) {
                fprintf(stderr, "%s: -set-kvno requires an argument\n", PROG);
                usage();
                return 1;
            }
            target_kvno = atoi(argv[++arg]);
            arg++;
        } else {
            break;
        }
    }

    if (argc - arg != 2) {
        usage();
        return 1;
    }
    keytab_name = argv[arg];
    princ_name  = argv[arg + 1];

    code = krb5_init_context(&ctx);
    if (code) {
        com_err(PROG, code, "while initializing context");
        return 1;
    }

    code = krb5_parse_name(ctx, princ_name, &princ);
    if (code) {
        com_err(PROG, code, "while parsing principal '%s'", princ_name);
        goto cleanup;
    }

    code = krb5_kt_resolve(ctx, keytab_name, &keytab);
    if (code) {
        com_err(PROG, code, "while opening keytab '%s'", keytab_name);
        goto cleanup;
    }

    code = krb5_kt_start_seq_get(ctx, keytab, &cursor);
    if (code) {
        com_err(PROG, code, "while scanning keytab");
        goto cleanup;
    }
    cursor_valid = TRUE;
    memset(&entry, 0, sizeof(entry));

    while ((code = krb5_kt_next_entry(ctx, keytab, &entry, &cursor)) == 0) {
        if (!krb5_principal_compare(ctx, princ, entry.principal)) {
            krb5_free_keytab_entry_contents(ctx, &entry);
            memset(&entry, 0, sizeof(entry));
            continue;
        }
        if (nkeys >= capacity) {
            krb5_keyblock *tmp;
            capacity = capacity ? capacity * 2 : 8;
            tmp = realloc(keyblocks, capacity * sizeof(*keyblocks));
            if (!tmp) {
                krb5_free_keytab_entry_contents(ctx, &entry);
                code = ENOMEM;
                goto cleanup;
            }
            keyblocks = tmp;
        }
        if ((int)entry.vno > max_kvno)
            max_kvno = (int)entry.vno;
        code = krb5_copy_keyblock_contents(ctx, &entry.key, &keyblocks[nkeys]);
        if (code) {
            krb5_free_keytab_entry_contents(ctx, &entry);
            goto cleanup;
        }
        fprintf(stderr, "  Found: kvno=%d enctype=%d\n",
                entry.vno, entry.key.enctype);
        nkeys++;
        krb5_free_keytab_entry_contents(ctx, &entry);
        memset(&entry, 0, sizeof(entry));
    }
    if (code != KRB5_KT_END) {
        com_err(PROG, code, "while scanning keytab");
        goto cleanup;
    }
    code = 0;
    (void)krb5_kt_end_seq_get(ctx, keytab, &cursor);
    cursor_valid = FALSE;

    if (nkeys == 0) {
        fprintf(stderr, "%s: no keytab entries for '%s'\n", PROG, princ_name);
        code = KRB5KRB_AP_ERR_NOKEY;
        goto cleanup;
    }

    if (auto_kvno && target_kvno < 0)
        target_kvno = max_kvno;

    fprintf(stderr, "%s: loading %d keyblock(s) for '%s'%s\n",
            PROG, nkeys, princ_name,
            target_kvno >= 0 ? "" : " (kvno will be incremented)");

    memset(&params, 0, sizeof(params));
    params.mask = KADM5_CONFIG_REALM;
    code = krb5_get_default_realm(ctx, &realm);
    if (code) {
        com_err(PROG, code, "while getting default realm");
        goto cleanup;
    }
    params.realm = realm;

    code = kadm5_init_with_password(ctx,
                                    "kadmin/admin",
                                    "",
                                    KADM5_ADMIN_SERVICE,
                                    &params,
                                    KADM5_STRUCT_VERSION,
                                    KADM5_API_VERSION_4,
                                    NULL,
                                    &kadm_handle);
    if (code) {
        com_err(PROG, code, "while initializing kadm5");
        goto cleanup;
    }

    /* Install the keyblocks. kadm5_setkey_principal_3() re-encrypts with
     * the local master key and increments the kvno by 1. */
    code = kadm5_setkey_principal_3(kadm_handle, princ, keepold,
                                    0, NULL, keyblocks, nkeys);
    if (code) {
        com_err(PROG, code, "while loading keys for '%s'", princ_name);
        goto cleanup;
    }

    /* Optionally set the kvno to match the source realm. */
    if (target_kvno >= 0) {
        memset(&mod_ent, 0, sizeof(mod_ent));
        mod_ent.principal = princ;
        mod_ent.kvno = (krb5_kvno)target_kvno;
        code = kadm5_modify_principal(kadm_handle, &mod_ent, KADM5_KVNO);
        if (code) {
            com_err(PROG, code, "while setting kvno=%d for '%s'",
                    target_kvno, princ_name);
            goto cleanup;
        }
        printf("Keys for '%s' loaded (%d keyblock(s)), kvno set to %d.\n",
               princ_name, nkeys, target_kvno);
    } else {
        printf("Keys for '%s' loaded (%d keyblock(s)).\n",
               princ_name, nkeys);
    }

cleanup:
    if (cursor_valid)
        (void)krb5_kt_end_seq_get(ctx, keytab, &cursor);
    if (keytab)
        (void)krb5_kt_close(ctx, keytab);
    for (i = 0; i < nkeys; i++)
        krb5_free_keyblock_contents(ctx, &keyblocks[i]);
    free(keyblocks);
    if (kadm_handle)
        kadm5_destroy(kadm_handle);
    if (princ)
        krb5_free_principal(ctx, princ);
    if (realm)
        krb5_free_default_realm(ctx, realm);
    if (ctx)
        krb5_free_context(ctx);
    return code ? 1 : 0;
}
