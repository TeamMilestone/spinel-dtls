# The retransmission timer: the client's first flight is lost, nothing comes
# back, and once dtlsv1_get_timeout's seconds have passed
# dtlsv1_handle_timeout sends it again and the handshake goes on.
require "dtls"

sctx = DTLS::Context.new.generate_certificate("server")
cctx = DTLS::Context.new.generate_certificate("client")
server = DTLS::Connection.new(sctx).set_accept_state
client = DTLS::Connection.new(cctx).set_connect_state

p server.dtlsv1_get_timeout.nil?
client.do_handshake(exception: false)
lost = client.bio_read_all
p lost.size >= 1
t = client.dtlsv1_get_timeout
p t > 0 && t <= 1.0
p client.dtlsv1_handle_timeout        # not due yet
p client.bio_read.nil?
sleep(t + 0.05)
p client.dtlsv1_handle_timeout        # due: the flight again
again = client.bio_read_all
p again.size == lost.size
again.each { |d| server.bio_write(d) }
6.times do
  server.do_handshake(exception: false)
  server.bio_read_all.each { |d| client.bio_write(d) }
  client.do_handshake(exception: false)
  client.bio_read_all.each { |d| server.bio_write(d) }
end
p [server.handshake_completed?, client.handshake_completed?]
server.close
client.close
