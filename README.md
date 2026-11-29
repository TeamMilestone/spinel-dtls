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
spin add dtls --git https://github.com/TeamMilestone/spinel-dtls --ref v0.3.1
```

`--ref` takes a tag or a branch (spin clones with `git clone --branch`), not a
commit SHA; each release is tagged `vX.Y.Z`. To move to a newer release,
change `ref` in spin.toml and run `spin lock`. A spin without
[matz/spinel#12760](https://github.com/matz/spinel/pull/12760) keeps the old
commit in spin.lock whatever the new ref says; with one, delete the
`[lock.dtls]` entry before `spin lock`.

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
ctx.require_srtp = true                       # no profile in common: handshake_failure
ctx.max_version = DTLS::DTLS1_2_VERSION       # what browsers speak for WebRTC
puts "a=fingerprint:sha-256 #{ctx.fingerprint}"

conn = DTLS::Connection.new(ctx, mtu: 1200).set_accept_state
conn.expected_peer_fingerprint = ARGV[0]      # the offer's a=fingerprint; another one: bad_certificate
sock = UDPSocket.new
sock.bind("0.0.0.0", 40000)
peer = nil

begin
  until conn.handshake_completed?
    if IO.select([sock], nil, nil, conn.dtlsv1_get_timeout || 1.0)
      data, from = sock.recvfrom(2048)
      next unless (20..63).cover?(data.getbyte(0))   # RFC 7983: DTLS; STUN and SRTP go elsewhere
      peer = Socket.sockaddr_in(from[1], from[3])
      conn.bio_write(data)
      conn.do_handshake(exception: false)
    else
      conn.dtlsv1_handle_timeout               # the last flight again
    end
    conn.bio_read_all.each { |d| sock.send(d, 0, peer) } if peer
  end
rescue DTLS::Error
  conn.bio_read_all.each { |d| sock.send(d, 0, peer) } if peer   # the alert that tells the peer
  raise
end

profile = conn.selected_srtp_profile          # "SRTP_AEAD_AES_128_GCM"
# both directions' master key and salt: RFC 5764 4.2, RFC 7714 12
length = { "SRTP_AES128_CM_SHA1_80" => 60, "SRTP_AES128_CM_SHA1_32" => 60,
           "SRTP_AEAD_AES_128_GCM" => 56, "SRTP_AEAD_AES_256_GCM" => 88 }.fetch(profile)
keys = conn.export_keying_material("EXTRACTOR-dtls_srtp", length)
p [profile, keys.bytesize]

# Keep handing DTLS datagrams in after the handshake: a peer that lost the
# last flight sends its Finished again, and read_nonblock answers it.
#   conn.bio_write(data); conn.read_nonblock(2048, exception: false)
#   conn.bio_read_all.each { |d| sock.send(d, 0, peer) }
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
| `require_srtp = true` | refuse a peer with no SRTP profile in common, during the handshake |
| `require_peer_fingerprint = true` | every connection waits for `expected_peer_fingerprint=` before the peer's certificate is taken (implies `require_peer_cert`) |
| `free` | release it; connections keep their own reference |

`DTLS::Connection.new(ctx, mtu: 1200)`:

| | |
|---|---|
| `set_accept_state`, `set_connect_state` | the server's role or the client's (SDP `a=setup`) |
| `expected_peer_fingerprint = fp` | `"AB:CD:..."`, `"sha-256 AB:CD:..."` or an Array of them: the peer must present a certificate with one, or the handshake fails with bad_certificate; raises where it could no longer be checked |
| `waiting_for_fingerprint?` | the peer's flight is held for `expected_peer_fingerprint=` |
| `bio_write(datagram)` | a datagram that arrived |
| `bio_read`, `bio_read_all` | the next datagram to send (nil when none), or all of them |
| `do_handshake(exception: true)` | true when done; else `:wait_readable` or `DTLS::WaitReadable` (`:wait_fingerprint` / `DTLS::WaitFingerprint` while the flight is held); failure raises `DTLS::Error`, with the alert for the peer in `bio_read` |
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
- DTLS 1.3 arrived in OpenSSL 4.1.0. Two 4.1+ peers may agree on it, and its
  first flight can pass a 1200-byte MTU; cap with
  `max_version = DTLS::DTLS1_2_VERSION` for WebRTC.
- No chain is validated: a DTLS-SRTP peer's certificate is self-signed, and
  what authenticates it is the fingerprint the signalling carried. Set
  `expected_peer_fingerprint` before the peer's certificate arrives and the
  handshake refuses a mismatch with bad_certificate (RFC 5763), before
  Finished, so the peer never sees the connection up. `require_peer_cert`
  alone only asks for a certificate; then compare `peer_fingerprint` yourself
  before using the keys.
- The fingerprint can arrive after the peer's first datagrams: an offer sent
  with `a=setup:passive` lets the answerer's ClientHello reach the offerer
  before the SDP answer that carries its fingerprint (RFC 5763 5). With the
  context's `require_peer_fingerprint`, the part of the peer's flight that
  carries its certificate is held (do_handshake answers `:wait_fingerprint`)
  until `expected_peer_fingerprint=` is given, then released into the
  handshake, which checks it as if it had been there all along. Only the
  ClientHello (for a server) or the HelloVerifyRequest (for a client) and
  alerts go on meanwhile. This works on every OpenSSL from 3.0, in either role.
- `expected_peer_fingerprint=` given where it can no longer be checked -- the
  handshake complete, the peer's certificate already verified, or a server's
  first flight sent without asking for a certificate -- raises `DTLS::Error`
  instead of checking nothing; an empty Array raises `ArgumentError`.
- Without `require_srtp`, a peer that offers no profile in common completes
  the handshake and `selected_srtp_profile` is nil.
- After the handshake, keep handing DTLS datagrams in: a peer that lost the
  last flight retransmits its Finished, and `read_nonblock` (or
  `do_handshake`) answers it into `bio_read`.
- OpenSSL accepts a peer without the extended master secret extension
  (RFC 7627) by default; browsers send it.
- The cookie exchange (`DTLSv1_listen`) is not here: in WebRTC, ICE has already
  checked the address.

## Tests

```sh
spin test                                   # in-process handshakes, timers, fingerprint (also late) and SRTP checks, failures
spinel $(spin flags) examples/interop.rb -o interop
./interop client openssl                    # against `openssl s_server -dtls1_2`
./interop server openssl                    # against `openssl s_client -dtls1_2`
```

The tests are Spinel-only (the package binds OpenSSL through Spinel's FFI), so
their `.expected` snapshots are Spinel's output, not CRuby's.

## Upstream

DTLS was proposed to CRuby's openssl in
[ruby/openssl#1169](https://github.com/ruby/openssl/issues/1169), and Spinel
follows CRuby's API ([matz/spinel#12740](https://github.com/matz/spinel/issues/12740)).
The maintainer prefers an `SSLSocket`-style DTLS socket over a datagram
transport to this package's memory-BIO connection. So when ruby/openssl has
DTLS, Spinel's bundled openssl follows that API, and code on this package
moves to it; the names here will not carry over.

## License

MIT. See [LICENSE](LICENSE).
