#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#include <stdio.h>
#include <string.h>

/* One browser Negotiate exchange, with MIT's acceptor replay cache enabled. */
int main(int argc, char **argv) {
    unsigned char input[49153];
    size_t length = fread(input, 1, sizeof(input), stdin);
    if (argc != 2 || ferror(stdin) || !length || length == sizeof(input)) return 1;

    OM_uint32 minor, flags;
    gss_buffer_desc service = { strlen(argv[1]), argv[1] };
    gss_buffer_desc token = { length, input }, output = GSS_C_EMPTY_BUFFER;
    gss_buffer_desc principal = GSS_C_EMPTY_BUFFER;
    gss_name_t acceptor = GSS_C_NO_NAME, initiator = GSS_C_NO_NAME;
    gss_cred_id_t credential = GSS_C_NO_CREDENTIAL;
    gss_ctx_id_t context = GSS_C_NO_CONTEXT;
    gss_OID mechanism = GSS_C_NO_OID;
    /* RFC 4178 SPNEGO, restricted to negotiating the Kerberos mechanism. */
    static unsigned char spnego_oid[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02 };
    gss_OID_desc mechanisms[] = { *gss_mech_krb5, { sizeof(spnego_oid), spnego_oid } };
    gss_OID_set_desc accept_mechanisms = { 2, mechanisms }, kerberos = { 1, mechanisms };
    int result = 1;

    if (gss_import_name(&minor, &service, GSS_KRB5_NT_PRINCIPAL_NAME, &acceptor) != GSS_S_COMPLETE) goto done;
    if (gss_acquire_cred(&minor, acceptor, GSS_C_INDEFINITE, &accept_mechanisms, GSS_C_ACCEPT,
                         &credential, NULL, NULL) != GSS_S_COMPLETE) goto done;
    if (gss_set_neg_mechs(&minor, credential, &kerberos) != GSS_S_COMPLETE) goto done;
    if (gss_accept_sec_context(&minor, &context, credential, &token, GSS_C_NO_CHANNEL_BINDINGS,
                               &initiator, &mechanism, &output, &flags, NULL, NULL) != GSS_S_COMPLETE) goto done;
    if (!gss_oid_equal(mechanism, gss_mech_krb5) || (flags & GSS_C_ANON_FLAG)) goto done;
    if (gss_display_name(&minor, initiator, &principal, NULL) != GSS_S_COMPLETE) goto done;
    if (!principal.length || principal.length > 512 || memchr(principal.value, '\n', principal.length)) goto done;
    if (fwrite(principal.value, 1, principal.length, stdout) != principal.length || putchar('\n') == EOF) goto done;
    if (output.length && fwrite(output.value, 1, output.length, stdout) != output.length) goto done;
    result = fflush(stdout) == 0 ? 0 : 1;

done:
    gss_release_buffer(&minor, &principal);
    gss_release_buffer(&minor, &output);
    if (context != GSS_C_NO_CONTEXT) gss_delete_sec_context(&minor, &context, GSS_C_NO_BUFFER);
    if (initiator != GSS_C_NO_NAME) gss_release_name(&minor, &initiator);
    if (credential != GSS_C_NO_CREDENTIAL) gss_release_cred(&minor, &credential);
    if (acceptor != GSS_C_NO_NAME) gss_release_name(&minor, &acceptor);
    return result;
}
