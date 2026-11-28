# What fails, and how: an unknown SRTP profile, protocol versions with
# nothing in common, a peer without the certificate the context requires,
# a datagram that is no DTLS, and a closed connection.
require "dtls"

def pump(a, b, n = 6)
  n.times do
    [[a, b], [b, a]].each do |from, to|
      begin
        from.do_handshake(exception: false)
      rescue DTLS::Error => e
        return [:error, e.class]
      end
      from.bio_read_all.each { |d| to.bio_write(d) }
    end
  end
  [a.handshake_completed?, b.handshake_completed?]
end

begin
  DTLS::Context.new.tlsext_use_srtp = "SRTP_NO_SUCH_PROFILE"
  p :no_error
rescue DTLS::Error => e
  p e.class
end

# a DTLS 1.0-only client against a DTLS 1.2-only server
s = DTLS::Context.new.generate_certificate("s")
s.min_version = DTLS::DTLS1_2_VERSION
c = DTLS::Context.new
c.max_version = DTLS::DTLS1_VERSION
p pump(DTLS::Connection.new(c).set_connect_state, DTLS::Connection.new(s).set_accept_state)

# the server requires a certificate the client does not have
s = DTLS::Context.new.generate_certificate("s")
s.require_peer_cert = true
c = DTLS::Context.new
p pump(DTLS::Connection.new(c).set_connect_state, DTLS::Connection.new(s).set_accept_state)

# no SRTP profile in common: the handshake completes without one
s = DTLS::Context.new.generate_certificate("s")
s.tlsext_use_srtp = "SRTP_AES128_CM_SHA1_32"
c = DTLS::Context.new
c.tlsext_use_srtp = "SRTP_AEAD_AES_256_GCM"
server = DTLS::Connection.new(s).set_accept_state
client = DTLS::Connection.new(c).set_connect_state
p pump(client, server)
p [server.selected_srtp_profile, client.selected_srtp_profile]

# a datagram that is no DTLS: dropped, as DTLS drops what it cannot read
server = DTLS::Connection.new(DTLS::Context.new.generate_certificate("s")).set_accept_state
server.bio_write("\x16\xfe\xfdgarbage".b)
p server.do_handshake(exception: false)
begin
  server.do_handshake
  p :no_error
rescue DTLS::WaitReadable => e
  p [e.class, e.is_a?(DTLS::Error)]
end

server.close
begin
  server.bio_read
  p :no_error
rescue DTLS::Error => e
  p e.message
end
