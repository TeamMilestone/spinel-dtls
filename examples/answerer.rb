# The README's example: a WebRTC-style answerer, the DTLS server.
# ./answerer <the offer's sha-256 fingerprint>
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
