# A fingerprint that arrives after the peer's first datagrams, as an SDP
# answer can arrive after the ClientHello (RFC 5763 5). With the context's
# require_peer_fingerprint the part of the peer's flight that carries its
# certificate is held until expected_peer_fingerprint= is given, and the
# handshake then checks it as it would have; without it, a fingerprint that
# can no longer be checked is refused rather than checked against nothing.
require "dtls"

def context(name, await: false)
  ctx = DTLS::Context.new.generate_certificate(name)
  ctx.tlsext_use_srtp = "SRTP_AES128_CM_SHA1_80"
  ctx.max_version = DTLS::DTLS1_2_VERSION
  ctx.require_peer_fingerprint = true if await
  ctx
end

def step(conn)
  conn.do_handshake(exception: false)
rescue DTLS::Error => e
  e.message.include?("alert bad certificate") ? :got_bad_certificate : e.message
end

# one round trip, client first; what each side's do_handshake answered
def round(client, server)
  a = step(client)
  client.bio_read_all.each { |d| server.bio_write(d) }
  b = step(server)
  server.bio_read_all.each { |d| client.bio_write(d) }
  [a, b]
end

def late(conn, fp)
  conn.expected_peer_fingerprint = fp
  :set
rescue DTLS::Error => e
  e.message
end

sctx = context("server")
cctx = context("client")
wait_s = context("waiting server", await: true)
wait_c = context("waiting client", await: true)

# the server waits for the client's fingerprint, then takes it
client = DTLS::Connection.new(cctx).set_connect_state
server = DTLS::Connection.new(wait_s).set_accept_state
p round(client, server)
p round(client, server)
p [server.waiting_for_fingerprint?, server.handshake_completed?]
server.expected_peer_fingerprint = cctx.fingerprint
p server.waiting_for_fingerprint?
p round(client, server)
round(client, server)
p [client.handshake_completed?, server.handshake_completed?, server.peer_fingerprint == cctx.fingerprint]

# ... or refuses one that is not the client's, inside the handshake
client = DTLS::Connection.new(cctx).set_connect_state
server = DTLS::Connection.new(wait_s).set_accept_state
2.times { round(client, server) }
server.expected_peer_fingerprint = sctx.fingerprint
p round(client, server)
p round(client, server)
p [client.handshake_completed?, server.handshake_completed?]

# the client waits for the server's fingerprint
client = DTLS::Connection.new(wait_c).set_connect_state
server = DTLS::Connection.new(sctx).set_accept_state
p round(client, server)
p round(client, server)
client.expected_peer_fingerprint = "sha-256 " + sctx.fingerprint
3.times { round(client, server) }
p [client.handshake_completed?, server.handshake_completed?]

# every record of a datagram is looked at, not the first: the client's
# ClientHello record put in front of each datagram of its next flight does
# not carry that flight past the hold
client = DTLS::Connection.new(cctx).set_connect_state
server = DTLS::Connection.new(wait_s).set_accept_state
client.do_handshake(exception: false)
hello = client.bio_read_all
hello.each { |d| server.bio_write(d) }
server.do_handshake(exception: false)
first = hello[0].byteslice(0, 13 + hello[0].getbyte(11) * 256 + hello[0].getbyte(12))
server.bio_read_all.each { |d| client.bio_write(d) }
client.do_handshake(exception: false)
client.bio_read_all.each { |d| server.bio_write(first + d) }
p step(server)
p [server.waiting_for_fingerprint?, server.handshake_completed?]
server.expected_peer_fingerprint = sctx.fingerprint      # not the client's
# OpenSSL 3.5 and later read on past the repeated ClientHello and refuse the
# certificate; 3.0 drops the rest of such a datagram and waits. Either way
# the handshake does not complete.
r = step(server)
p [server.handshake_completed?, r == :wait_readable || r.to_s.include?("matches no expected fingerprint")]

# without require_peer_fingerprint: a server whose first flight asked for no
# certificate cannot check one any more
client = DTLS::Connection.new(cctx).set_connect_state
server = DTLS::Connection.new(sctx).set_accept_state
round(client, server)
p late(server, cctx.fingerprint)

# a client that already verified the server's certificate
client = DTLS::Connection.new(cctx).set_connect_state
server = DTLS::Connection.new(sctx).set_accept_state
round(client, server)
client.do_handshake(exception: false)
p late(client, sctx.fingerprint)

# a complete handshake
3.times { round(client, server) }
p late(server, cctx.fingerprint)

begin
  DTLS::Connection.new(cctx).expected_peer_fingerprint = []
  p :accepted
rescue ArgumentError => e
  p [e.class, e.message]
end
