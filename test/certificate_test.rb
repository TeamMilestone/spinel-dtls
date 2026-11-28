# A context's certificate and key from the program's own OpenSSL objects --
# a certificate built and signed with OpenSSL::X509, and its PEM -- and what
# is refused: a key that is not the certificate's, bytes that are no
# certificate.
require "dtls"

key = OpenSSL::PKey::EC.generate("prime256v1")
cert = OpenSSL::X509::Certificate.new
cert.version = 2
cert.serial = 20261128
cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=yeouido.example")
cert.not_before = Time.now - 3600
cert.not_after = Time.now + 86400
cert.public_key = key
cert.sign(key, "SHA256")

sctx = DTLS::Context.new
p sctx.cert.nil?
p sctx.fingerprint
sctx.cert = cert
sctx.key = key
p sctx.cert.to_der == cert.to_der

cctx = DTLS::Context.new
cctx.cert = cert.to_pem
cctx.key = key.private_to_pem
p cctx.cert.subject.to_s

server = DTLS::Connection.new(sctx).set_accept_state
client = DTLS::Connection.new(cctx).set_connect_state
5.times do
  client.do_handshake(exception: false)
  client.bio_read_all.each { |d| server.bio_write(d) }
  server.do_handshake(exception: false)
  server.bio_read_all.each { |d| client.bio_write(d) }
end
p [server.handshake_completed?, client.handshake_completed?]
p client.peer_cert.to_der == cert.to_der
# the server did not ask for the client's certificate
p server.peer_cert.nil?
p server.peer_fingerprint
server.close
client.close

other = OpenSSL::PKey::EC.generate("prime256v1")
ctx = DTLS::Context.new
ctx.cert = cert
begin
  ctx.key = other
  p :no_error
rescue DTLS::Error => e
  p [e.class, e.message]
end
begin
  DTLS::Context.new.cert = "not a certificate"
  p :no_error
rescue DTLS::Error => e
  p e.class
end
