# The README's example: a WebRTC-style answerer, the DTLS server.
# ./answerer <the offer's sha-256 fingerprint>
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
