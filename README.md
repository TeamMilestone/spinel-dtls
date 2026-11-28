# spinel-dtls

DTLS for [Spinel](https://github.com/matz/spinel) programs, over datagrams the
program carries itself. `require "dtls"`.

The connection owns no socket. The program reads its UDP socket, hands the
DTLS datagrams in, and sends what comes out. That is what DTLS-SRTP
([RFC 5764](https://www.rfc-editor.org/rfc/rfc5764)) needs: one UDP port
carries STUN, DTLS and SRTP, told apart by the first byte of each datagram
([RFC 7983](https://www.rfc-editor.org/rfc/rfc7983)), so a WebRTC endpoint or
a SIP media server keeps STUN and SRTP for itself and passes DTLS on. After the
handshake the SRTP keys come from the exporter, and the peer's certificate is
checked against the fingerprint in the SDP.

It is a thin layer over the system's OpenSSL (3.0 or later), with OpenSSL's
names, and CRuby openssl's where CRuby has one (`export_keying_material`,
`peer_cert`, `min_version=`, `max_version=`). Certificates and keys can be the
program's own `OpenSSL::X509::Certificate` and `OpenSSL::PKey` objects.

## Install

```sh
spin add dtls --git https://github.com/TeamMilestone/spinel-dtls
```

It needs OpenSSL's headers and libraries (`libssl-dev` on Debian and Ubuntu,
`openssl@3` from Homebrew). spin compiles the package's C with the flags
`pkg-config openssl` gives; on a machine with several OpenSSLs, point
`PKG_CONFIG_PATH` at the one Spinel links, so the headers and the library are
the same version.

## Example

A WebRTC-style endpoint: the answerer of an SDP exchange, the DTLS server,
with SRTP keys out of the handshake.

```ruby
require "dtls"
require "socket"

ctx = DTLS::Context.new
ctx.generate_certificate("media")            # self-signed P-256
ctx.tlsext_use_srtp = "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80"
ctx.require_peer_cert = true                  # any chain; checked by fingerprint below
ctx.max_version = DTLS::DTLS1_2_VERSION       # what browsers speak for WebRTC
puts "a=fingerprint:sha-256 #{ctx.fingerprint}"

remote_fingerprint = ARGV[0]                  # the offer's a=fingerprint:sha-256 value
conn = DTLS::Connection.new(ctx, mtu: 1200).set_accept_state
sock = UDPSocket.new
sock.bind("0.0.0.0", 40000)
peer = nil

until conn.handshake_completed?
  if IO.select([sock], nil, nil, conn.dtlsv1_get_timeout || 1.0)
    data, from = sock.recvfrom(2048)
    next unless (20..63).cover?(data.getbyte(0))   # RFC 7983: DTLS; STUN and SRTP go elsewhere
    peer = Socket.sockaddr_in(from[1], from[3])
    conn.bio_write(data)
    conn.do_handshake(exception: false)
  else
    conn.dtlsv1_handle_timeout                 # the last flight again
  end
  conn.bio_read_all.each { |d| sock.send(d, 0, peer) } if peer
end

raise "not the peer in the SDP" unless conn.peer_fingerprint == remote_fingerprint
profile = conn.selected_srtp_profile          # "SRTP_AEAD_AES_128_GCM"
keys = conn.export_keying_material("EXTRACTOR-dtls_srtp", 56)   # 2x(16+12) for AEAD_AES_128_GCM
```

## API

`DTLS::Context` (one `SSL_CTX` over `DTLS_method()`):

| | |
|---|---|
| `cert = cert` | an `OpenSSL::X509::Certificate`, or its DER or PEM |
| `key = key` | an `OpenSSL::PKey`, or its DER or PEM; checked against the certificate |
| `generate_certificate(cn = "dtls", days: 30)` | a new P-256 key and a self-signed certificate on it |
| `cert` | the certificate presented, or nil |
| `fingerprint(digest = "sha-256")` | `"AB:CD:..."`, as SDP's `a=fingerprint` spells it |
| `tlsext_use_srtp = "A:B"` | SRTP profiles offered, in preference order |
| `min_version =`, `max_version =` | `DTLS::DTLS1_VERSION`, `DTLS::DTLS1_2_VERSION`, or nil |
| `require_peer_cert = true` | ask for the peer's certificate and fail without one, accepting any chain |
| `free` | release it; connections keep their own reference |

`DTLS::Connection.new(ctx, mtu: 1200)`:

| | |
|---|---|
| `set_accept_state`, `set_connect_state` | the server's role or the client's (SDP `a=setup`) |
| `bio_write(datagram)` | a datagram that arrived |
| `bio_read`, `bio_read_all` | the next datagram to send (nil when none), or all of them |
| `do_handshake(exception: true)` | true when done; else `:wait_readable` or `DTLS::WaitReadable`; failure raises `DTLS::Error` |
| `handshake_completed?` | |
| `dtlsv1_get_timeout` | seconds until a retransmit is due, or nil |
| `dtlsv1_handle_timeout` | retransmits if due; true when it did |
| `selected_srtp_profile` | the agreed profile's name, or nil |
| `export_keying_material(label, length, context = nil)` | RFC 5705 |
| `peer_cert`, `peer_fingerprint(digest = "sha-256")` | the peer's certificate |
| `version`, `cipher` | `"DTLSv1.2"`, the cipher suite |
| `write(data)`, `read_nonblock(maxlen, exception: true)` | application data (nil at the peer's close_notify) |
| `shutdown` | queue close_notify; true once the peer's arrived too |
| `close`, `closed?` | release it |

A connection and its context hold OpenSSL memory until `close` and `free`.

## Notes

- Datagram boundaries are kept by a BIO of the package's own, a queue of whole
  datagrams, on every OpenSSL from 3.0; `BIO_s_mem` runs records together, and
  `BIO_s_dgram_mem` arrives only in 3.2.
- Two OpenSSL 3.5+ peers may agree on DTLS 1.3, whose first flight can pass a
  1200-byte MTU; cap with `max_version = DTLS::DTLS1_2_VERSION` for WebRTC.
- `require_peer_cert = true` does not validate a chain: a DTLS-SRTP peer's
  certificate is self-signed, and what authenticates it is the fingerprint
  the signalling carried. Compare `peer_fingerprint` with it before using the
  keys.
- The cookie exchange (`DTLSv1_listen`) is not here: in WebRTC, ICE has already
  checked the address.

## Tests

```sh
spin test                                   # in-process handshakes, timers, failures
spinel $(spin flags) examples/interop.rb -o interop
./interop client openssl                    # against `openssl s_server -dtls1_2`
./interop server openssl                    # against `openssl s_client -dtls1_2`
```

The tests are Spinel-only (the package binds OpenSSL through Spinel's FFI), so
their `.expected` snapshots are Spinel's output, not CRuby's.

## Upstream

The same shape was proposed to CRuby's openssl as `OpenSSL::SSL::Connection`
([ruby/openssl#1169](https://github.com/ruby/openssl/issues/1169)); Spinel
follows CRuby's API ([matz/spinel#12740](https://github.com/matz/spinel/issues/12740)).
If ruby/openssl takes it, Spinel's bundled openssl can follow, and this
package's names are meant to carry over.

## License

MIT. See [LICENSE](LICENSE).
