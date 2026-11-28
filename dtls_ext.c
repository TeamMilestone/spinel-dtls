/* dtls_ext.c -- DTLS over datagrams the program carries, for the dtls package.
 *
 * The connection owns no socket. Each endpoint is an SSL over two BIOs of its
 * own kind (dtls_dq below): a queue of whole datagrams. What the program
 * received goes into the read queue one datagram at a time (bio_write), and
 * what OpenSSL sends comes out of the write queue one datagram at a time
 * (bio_read). A memory BIO would not do: BIO_s_mem runs several records
 * together, so a read hands back more than one datagram at once, and
 * BIO_s_dgram_mem, which keeps the boundaries, needs OpenSSL 3.2. The queue
 * keeps them on every OpenSSL from 3.0.
 *
 * Strings come back through Spinel's binary-safe FFI return (:binstr), whose
 * length rides sp_ffi_bin_len; the bytes stay in a per-thread buffer until
 * the next call copies them out.
 */
#include "spinel/runtime.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
# error "the dtls package needs OpenSSL 3.0 or later"
#endif

/* ---- errors: the last failure's text, per thread ---------------------- */

static SP_TLS char dtls_err[256];

const char *dtls_last_error(void) { return dtls_err; }

static void dtls_note(const char *what) {
  unsigned long e = ERR_get_error();
  if (e) {
    char reason[200];
    ERR_error_string_n(e, reason, sizeof reason);
    snprintf(dtls_err, sizeof dtls_err, "%s: %s", what, reason);
  } else {
    snprintf(dtls_err, sizeof dtls_err, "%s", what);
  }
  ERR_clear_error();
}

/* ---- the binary-safe return buffer ------------------------------------- */

static SP_TLS unsigned char *dtls_out;
static SP_TLS size_t dtls_out_cap;

static unsigned char *dtls_out_room(size_t n) {
  if (n + 1 > dtls_out_cap) {
    size_t cap = dtls_out_cap ? dtls_out_cap : 2048;
    while (cap < n + 1) cap *= 2;
    unsigned char *p = realloc(dtls_out, cap);
    if (!p) return NULL;
    dtls_out = p;
    dtls_out_cap = cap;
  }
  return dtls_out;
}

/* n bytes at p, handed back as a String of exactly n bytes */
static const char *dtls_ret(const void *p, size_t n) {
  unsigned char *o = dtls_out_room(n);
  if (!o) { sp_ffi_bin_len = 0; return ""; }
  if (n) memcpy(o, p, n);
  o[n] = 0;
  sp_ffi_bin_len = (int)n;
  return (const char *)o;
}

static const char *dtls_ret_empty(void) {
  sp_ffi_bin_len = 0;
  return "";
}

/* ---- dtls_dq: a BIO that is a queue of whole datagrams ----------------- */

typedef struct dtls_dgram {
  struct dtls_dgram *next;
  size_t len;
  unsigned char data[];
} dtls_dgram;

typedef struct {
  dtls_dgram *head, *tail;
  size_t count;
} dtls_queue;

static BIO_METHOD *dtls_dq_method;

static int dtls_dq_create(BIO *b) {
  dtls_queue *q = calloc(1, sizeof *q);
  if (!q) return 0;
  BIO_set_data(b, q);
  BIO_set_init(b, 1);
  return 1;
}

static void dtls_dq_clear(dtls_queue *q) {
  while (q->head) {
    dtls_dgram *d = q->head;
    q->head = d->next;
    free(d);
  }
  q->tail = NULL;
  q->count = 0;
}

static int dtls_dq_destroy(BIO *b) {
  dtls_queue *q = BIO_get_data(b);
  if (q) {
    dtls_dq_clear(q);
    free(q);
  }
  BIO_set_data(b, NULL);
  return 1;
}

/* one write is one datagram */
static int dtls_dq_write(BIO *b, const char *in, int n) {
  BIO_clear_retry_flags(b);
  if (n < 0) return -1;
  dtls_queue *q = BIO_get_data(b);
  dtls_dgram *d = malloc(sizeof *d + (size_t)n);
  if (!d) return -1;
  d->next = NULL;
  d->len = (size_t)n;
  if (n) memcpy(d->data, in, (size_t)n);
  if (q->tail) q->tail->next = d; else q->head = d;
  q->tail = d;
  q->count++;
  return n;
}

/* one read is one datagram; a buffer shorter than it gets its first bytes
   and the rest is dropped, as recv(2) drops the rest of a datagram */
static int dtls_dq_read(BIO *b, char *out, int cap) {
  BIO_clear_retry_flags(b);
  dtls_queue *q = BIO_get_data(b);
  dtls_dgram *d = q->head;
  if (!d) {
    BIO_set_retry_read(b);
    return -1;
  }
  q->head = d->next;
  if (!q->head) q->tail = NULL;
  q->count--;
  int n = d->len < (size_t)cap ? (int)d->len : cap;
  if (n > 0) memcpy(out, d->data, (size_t)n);
  free(d);
  return n;
}

static long dtls_dq_ctrl(BIO *b, int cmd, long num, void *ptr) {
  (void)num; (void)ptr;
  dtls_queue *q = BIO_get_data(b);
  switch (cmd) {
    case BIO_CTRL_PENDING:
      return q && q->head ? (long)q->head->len : 0;
    case BIO_CTRL_WPENDING:
      return 0;
    case BIO_CTRL_FLUSH:
      return 1;
    case BIO_CTRL_RESET:
      if (q) dtls_dq_clear(q);
      return 1;
    case BIO_CTRL_DGRAM_QUERY_MTU:
      return 0;                    /* the MTU is the one SSL_set_mtu was given */
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
      return 1200;
    case BIO_CTRL_DGRAM_MTU_EXCEEDED:
      return 0;
    case BIO_CTRL_DGRAM_GET_MTU_OVERHEAD:
      return 28;                   /* IPv4 + UDP headers, as a dgram BIO answers */
    case BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT:
      return 1;                    /* the program runs the timer */
    case BIO_CTRL_DGRAM_SET_CONNECTED:
      return 1;
    default:
      return 0;
  }
}

static BIO_METHOD *dtls_dq(void) {
  if (!dtls_dq_method) {
    BIO_METHOD *m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "dtls datagram queue");
    if (!m) return NULL;
    BIO_meth_set_create(m, dtls_dq_create);
    BIO_meth_set_destroy(m, dtls_dq_destroy);
    BIO_meth_set_write(m, dtls_dq_write);
    BIO_meth_set_read(m, dtls_dq_read);
    BIO_meth_set_ctrl(m, dtls_dq_ctrl);
    dtls_dq_method = m;
  }
  return dtls_dq_method;
}

/* ---- the context ------------------------------------------------------- */

void *dtls_ctx_new(void) {
  dtls_err[0] = 0;
  if (!dtls_dq()) { dtls_note("BIO_meth_new"); return NULL; }
  SSL_CTX *ctx = SSL_CTX_new(DTLS_method());
  if (!ctx) { dtls_note("SSL_CTX_new"); return NULL; }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  return ctx;
}

void dtls_ctx_free(void *ctx) { SSL_CTX_free(ctx); }

static int dtls_is_pem(const char *buf, size_t len) {
  return len >= 11 && memcmp(buf, "-----BEGIN ", 11) == 0;
}

int dtls_ctx_use_cert(void *vctx, const char *buf, size_t len) {
  SSL_CTX *ctx = vctx;
  X509 *x = NULL;
  if (dtls_is_pem(buf, len)) {
    BIO *in = BIO_new_mem_buf(buf, (int)len);
    if (in) x = PEM_read_bio_X509(in, NULL, NULL, NULL);
    BIO_free(in);
  } else {
    const unsigned char *p = (const unsigned char *)buf;
    x = d2i_X509(NULL, &p, (long)len);
  }
  if (!x) { dtls_note("certificate"); return 0; }
  int ok = SSL_CTX_use_certificate(ctx, x) == 1;
  X509_free(x);
  if (!ok) dtls_note("SSL_CTX_use_certificate");
  return ok;
}

int dtls_ctx_use_key(void *vctx, const char *buf, size_t len) {
  SSL_CTX *ctx = vctx;
  EVP_PKEY *pk = NULL;
  if (dtls_is_pem(buf, len)) {
    BIO *in = BIO_new_mem_buf(buf, (int)len);
    if (in) pk = PEM_read_bio_PrivateKey(in, NULL, NULL, NULL);
    BIO_free(in);
  } else {
    const unsigned char *p = (const unsigned char *)buf;
    pk = d2i_AutoPrivateKey(NULL, &p, (long)len);
  }
  if (!pk) { dtls_note("private key"); return 0; }
  /* asked first, so the refusal reads the same on every OpenSSL */
  X509 *cert = SSL_CTX_get0_certificate(ctx);
  if (cert && X509_check_private_key(cert, pk) != 1) {
    EVP_PKEY_free(pk);
    ERR_clear_error();
    snprintf(dtls_err, sizeof dtls_err, "the private key does not match the certificate");
    return 0;
  }
  int ok = SSL_CTX_use_PrivateKey(ctx, pk) == 1;
  EVP_PKEY_free(pk);
  if (!ok) { dtls_note("SSL_CTX_use_PrivateKey"); return 0; }
  return 1;
}

/* A self-signed certificate on a new P-256 key, valid from a day ago for
   `days` days: what a WebRTC endpoint presents, its SHA-256 fingerprint in
   the SDP. */
int dtls_ctx_generate(void *vctx, const char *cn, long days) {
  SSL_CTX *ctx = vctx;
  EVP_PKEY *pk = EVP_EC_gen("P-256");
  X509 *x = X509_new();
  X509_NAME *n = X509_NAME_new();
  int ok = pk && x && n;
  if (ok) {
    unsigned char serial[8];
    BIGNUM *bn = NULL;
    ok = RAND_bytes(serial, sizeof serial) == 1 &&
         (serial[0] &= 0x7f, (bn = BN_bin2bn(serial, sizeof serial, NULL)) != NULL) &&
         BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) != NULL;
    BN_free(bn);
  }
  if (ok) {
    ok = X509_set_version(x, 2) &&
         X509_gmtime_adj(X509_getm_notBefore(x), -86400) &&
         X509_gmtime_adj(X509_getm_notAfter(x), days * 86400L) &&
         X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_UTF8, (const unsigned char *)cn, -1, -1, 0) &&
         X509_set_subject_name(x, n) && X509_set_issuer_name(x, n) &&
         X509_set_pubkey(x, pk) && X509_sign(x, pk, EVP_sha256()) > 0 &&
         SSL_CTX_use_certificate(ctx, x) == 1 && SSL_CTX_use_PrivateKey(ctx, pk) == 1;
  }
  if (!ok) dtls_note("generating a certificate");
  X509_NAME_free(n);
  X509_free(x);
  EVP_PKEY_free(pk);
  return ok;
}

/* "SRTP_AES128_CM_SHA1_80:SRTP_AEAD_AES_128_GCM"; 1 when OpenSSL took it */
int dtls_ctx_use_srtp(void *ctx, const char *profiles) {
  if (SSL_CTX_set_tlsext_use_srtp(ctx, profiles) != 0) {   /* OpenSSL's 0 is success */
    dtls_note("SSL_CTX_set_tlsext_use_srtp");
    return 0;
  }
  return 1;
}

/* 0 for either bound leaves OpenSSL's own */
int dtls_ctx_versions(void *ctx, long min, long max) {
  if (!SSL_CTX_set_min_proto_version(ctx, (int)min)) { dtls_note("min_version"); return 0; }
  if (!SSL_CTX_set_max_proto_version(ctx, (int)max)) { dtls_note("max_version"); return 0; }
  return 1;
}

static int dtls_accept_any(int ok, X509_STORE_CTX *store) {
  (void)ok; (void)store;
  return 1;
}

/* Ask the peer for its certificate and fail the handshake without one, but
   take whatever chain it is: DTLS-SRTP endpoints present self-signed
   certificates, which the program checks against the SDP's fingerprint
   (Connection#peer_fingerprint) once the handshake is done. */
void dtls_ctx_require_peer_cert(void *ctx, long on) {
  if (on) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, dtls_accept_any);
  else SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
}

static SP_TLS char dtls_fp[3 * EVP_MAX_MD_SIZE + 1];

static const char *dtls_fingerprint_of(X509 *x, const char *digest) {
  dtls_fp[0] = 0;
  if (!x) return dtls_fp;
  const EVP_MD *md = EVP_get_digestbyname(digest);
  unsigned char buf[EVP_MAX_MD_SIZE];
  unsigned int n = 0;
  if (!md || X509_digest(x, md, buf, &n) != 1) { dtls_note("X509_digest"); return dtls_fp; }
  static const char hex[] = "0123456789ABCDEF";
  char *o = dtls_fp;
  for (unsigned int i = 0; i < n; i++) {
    if (i) *o++ = ':';
    *o++ = hex[buf[i] >> 4];
    *o++ = hex[buf[i] & 15];
  }
  *o = 0;
  return dtls_fp;
}

/* "AB:CD:..." as SDP's a=fingerprint spells it; "" without a certificate */
const char *dtls_ctx_fingerprint(void *ctx, const char *digest) {
  return dtls_fingerprint_of(SSL_CTX_get0_certificate(ctx), digest);
}

const char *dtls_ctx_cert_der(void *ctx) {
  X509 *x = SSL_CTX_get0_certificate(ctx);
  unsigned char *der = NULL;
  int n = x ? i2d_X509(x, &der) : -1;
  if (n < 0) return dtls_ret_empty();
  const char *r = dtls_ret(der, (size_t)n);
  OPENSSL_free(der);
  return r;
}

/* ---- the connection ---------------------------------------------------- */

typedef struct {
  SSL *ssl;
  BIO *rbio, *wbio;      /* owned by ssl */
} dtls_conn;

static SP_TLS int dtls_state;   /* the last read's: 0 data, 1 want read, 2 closed, 3 error */

int dtls_conn_state(void) { return dtls_state; }

void *dtls_conn_new(void *ctx, long mtu) {
  dtls_err[0] = 0;
  dtls_conn *c = calloc(1, sizeof *c);
  if (!c) { dtls_note("out of memory"); return NULL; }
  c->ssl = SSL_new(ctx);
  c->rbio = BIO_new(dtls_dq());
  c->wbio = BIO_new(dtls_dq());
  if (!c->ssl || !c->rbio || !c->wbio) {
    dtls_note("SSL_new");
    BIO_free(c->rbio); BIO_free(c->wbio); SSL_free(c->ssl); free(c);
    return NULL;
  }
  SSL_set_bio(c->ssl, c->rbio, c->wbio);
  SSL_set_options(c->ssl, SSL_OP_NO_QUERY_MTU);
  if (mtu > 0) SSL_set_mtu(c->ssl, mtu);
  return c;
}

void dtls_conn_free(void *vc) {
  dtls_conn *c = vc;
  if (!c) return;
  SSL_free(c->ssl);      /* frees both BIOs */
  free(c);
}

void dtls_conn_accept_state(void *vc) { SSL_set_accept_state(((dtls_conn *)vc)->ssl); }
void dtls_conn_connect_state(void *vc) { SSL_set_connect_state(((dtls_conn *)vc)->ssl); }

int dtls_conn_set_mtu(void *vc, long mtu) {
  dtls_conn *c = vc;
  return (int)SSL_set_mtu(c->ssl, mtu);
}

/* a datagram that arrived */
int dtls_conn_feed(void *vc, const char *data, size_t len) {
  dtls_conn *c = vc;
  return BIO_write(c->rbio, data, (int)len) == (int)len;
}

int dtls_conn_pending(void *vc) {
  dtls_conn *c = vc;
  dtls_queue *q = BIO_get_data(c->wbio);
  return q ? (int)q->count : 0;
}

/* the next datagram to send, "" when there is none */
const char *dtls_conn_take(void *vc) {
  dtls_conn *c = vc;
  dtls_queue *q = BIO_get_data(c->wbio);
  if (!q || !q->head) return dtls_ret_empty();
  dtls_dgram *d = q->head;
  q->head = d->next;
  if (!q->head) q->tail = NULL;
  q->count--;
  const char *r = dtls_ret(d->data, d->len);
  free(d);
  return r;
}

/* 1 done, 0 waiting for the peer, -1 failed (dtls_last_error says why) */
int dtls_conn_handshake(void *vc) {
  dtls_conn *c = vc;
  dtls_err[0] = 0;
  ERR_clear_error();
  int rc = SSL_do_handshake(c->ssl);
  if (rc == 1) return 1;
  int e = SSL_get_error(c->ssl, rc);
  if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
  dtls_note("handshake");
  return -1;
}

int dtls_conn_finished(void *vc) { return SSL_is_init_finished(((dtls_conn *)vc)->ssl); }

/* seconds until a retransmit is due, -1 when no timer runs */
double dtls_conn_timeout(void *vc) {
  dtls_conn *c = vc;
  struct timeval tv;
  if (DTLSv1_get_timeout(c->ssl, &tv) != 1) return -1.0;
  return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

/* 1 when a flight went out again, 0 when nothing was due, -1 on failure */
int dtls_conn_handle_timeout(void *vc) {
  dtls_conn *c = vc;
  int rc = (int)DTLSv1_handle_timeout(c->ssl);
  if (rc < 0) dtls_note("DTLSv1_handle_timeout");
  return rc;
}

const char *dtls_conn_srtp_profile(void *vc) {
  const SRTP_PROTECTION_PROFILE *p = SSL_get_selected_srtp_profile(((dtls_conn *)vc)->ssl);
  return p && p->name ? p->name : "";
}

/* RFC 5705 keying material; "" when OpenSSL refuses (dtls_last_error) */
const char *dtls_conn_export(void *vc, const char *label, size_t label_len,
                             const char *context, size_t context_len, long use_context, size_t out_len) {
  dtls_conn *c = vc;
  unsigned char *o = dtls_out_room(out_len);
  if (!o) return dtls_ret_empty();
  if (SSL_export_keying_material(c->ssl, o, out_len, label, label_len,
                                 (const unsigned char *)context, context_len, (int)use_context) != 1) {
    dtls_note("SSL_export_keying_material");
    return dtls_ret_empty();
  }
  sp_ffi_bin_len = (int)out_len;
  return (const char *)o;
}

const char *dtls_conn_peer_cert_der(void *vc) {
  X509 *x = SSL_get1_peer_certificate(((dtls_conn *)vc)->ssl);
  if (!x) return dtls_ret_empty();
  unsigned char *der = NULL;
  int n = i2d_X509(x, &der);
  X509_free(x);
  if (n < 0) return dtls_ret_empty();
  const char *r = dtls_ret(der, (size_t)n);
  OPENSSL_free(der);
  return r;
}

const char *dtls_conn_peer_fingerprint(void *vc, const char *digest) {
  X509 *x = SSL_get1_peer_certificate(((dtls_conn *)vc)->ssl);
  const char *fp = dtls_fingerprint_of(x, digest);
  X509_free(x);
  return fp;
}

const char *dtls_conn_version(void *vc) { return SSL_get_version(((dtls_conn *)vc)->ssl); }

const char *dtls_conn_cipher(void *vc) {
  const SSL_CIPHER *ci = SSL_get_current_cipher(((dtls_conn *)vc)->ssl);
  return ci ? SSL_CIPHER_get_name(ci) : "";
}

/* application data: the bytes written, -1 on failure */
long dtls_conn_write(void *vc, const char *data, size_t len) {
  dtls_conn *c = vc;
  ERR_clear_error();
  int n = SSL_write(c->ssl, data, (int)len);
  if (n > 0) return n;
  dtls_note("SSL_write");
  return -1;
}

/* application data read: dtls_conn_state says what "" means */
const char *dtls_conn_read(void *vc, size_t max) {
  dtls_conn *c = vc;
  unsigned char *o = dtls_out_room(max);
  if (!o) { dtls_state = 3; return dtls_ret_empty(); }
  ERR_clear_error();
  int n = SSL_read(c->ssl, o, (int)max);
  if (n > 0) {
    dtls_state = 0;
    sp_ffi_bin_len = n;
    return (const char *)o;
  }
  int e = SSL_get_error(c->ssl, n);
  if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) dtls_state = 1;
  else if (e == SSL_ERROR_ZERO_RETURN) dtls_state = 2;
  else { dtls_state = 3; dtls_note("SSL_read"); }
  return dtls_ret_empty();
}

/* close_notify into the write queue; 1 when the peer's has arrived too */
int dtls_conn_shutdown(void *vc) {
  dtls_conn *c = vc;
  ERR_clear_error();
  int rc = SSL_shutdown(c->ssl);
  if (rc < 0) ERR_clear_error();
  return rc == 1;
}
