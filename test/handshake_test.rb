# Two endpoints in one process, the datagrams between them pumped by hand as
# a UDP demux would hand them over: the handshake, the SRTP profile both
# agree on, the same RFC 5705 keying material on both sides, and each side
# seeing the other's certificate by the fingerprint the other announces.
require "dtls"

def endpoint(name)
  ctx = DTLS::Context.new
  ctx.generate_certificate(name)
  ctx.tlsext_use_srtp = "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80"
  ctx.require_peer_cert = true
  ctx.max_version = DTLS::DTLS1_2_VERSION
  ctx
end

sctx = endpoint("sinchon")
cctx = endpoint("hapjeong")
server = DTLS::Connection.new(sctx).set_accept_state
client = DTLS::Connection.new(cctx).set_connect_state

rounds = 0
largest = 0
until server.handshake_completed? && client.handshake_completed?
  rounds += 1
  raise "no progress" if rounds > 10
  client.do_handshake(exception: false)
  client.bio_read_all.each { |d| largest = d.bytesize if d.bytesize > largest; server.bio_write(d) }
  server.do_handshake(exception: false)
  server.bio_read_all.each { |d| largest = d.bytesize if d.bytesize > largest; client.bio_write(d) }
end
p [:rounds, rounds, :within_mtu, largest <= 1200]
p [server.version, client.version]
p [server.selected_srtp_profile, client.selected_srtp_profile]

ks = server.export_keying_material("EXTRACTOR-dtls_srtp", 60)
kc = client.export_keying_material("EXTRACTOR-dtls_srtp", 60)
p [ks.bytesize, ks == kc, ks.encoding]
p server.export_keying_material("EXPORTER-test", 16, "") == client.export_keying_material("EXPORTER-test", 16, "")
p server.export_keying_material("EXPORTER-test", 16, "") == server.export_keying_material("EXPORTER-test", 16)

p client.peer_fingerprint == sctx.fingerprint
p server.peer_fingerprint == cctx.fingerprint
p sctx.fingerprint.split(":").size
p sctx.fingerprint("sha-1").split(":").size
p client.peer_cert.subject.to_s
p server.peer_cert.to_der == cctx.cert.to_der

# application data both ways
client.write("Mapo bridge")
client.bio_read_all.each { |d| server.bio_write(d) }
p server.read_nonblock(100)
p server.read_nonblock(100, exception: false)
server.write("\x00\xffbinary".b)
server.bio_read_all.each { |d| client.bio_write(d) }
p client.read_nonblock(100)

# close_notify
p client.shutdown
client.bio_read_all.each { |d| server.bio_write(d) }
p server.read_nonblock(100)
server.close
client.close
p [server.closed?, client.closed?]
sctx.free
cctx.free
