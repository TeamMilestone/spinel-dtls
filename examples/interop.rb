# Interop with OpenSSL's own DTLS endpoint over UDP on loopback, in either
# role: `openssl s_server -dtls1_2` against this package's client, or
# `openssl s_client -dtls1_2` against its server. Each side exports the
# DTLS-SRTP keying material and prints it; the two must be equal.
#
#   spin run examples/interop.rb -- client [openssl]
#   spin run examples/interop.rb -- server [openssl]
#
# (or compile it with spinel against the package). Prints "interop <role>:
# OK" and exits 0 when the profile and the 60 bytes agree.
require "dtls"
require "socket"
require "tmpdir"

ROLE = ARGV[0] || "client"
stdin_w = nil
OPENSSL = ARGV[1] || "openssl"
PROFILE = "SRTP_AES128_CM_SHA1_80"
LABEL = "EXTRACTOR-dtls_srtp"

def hex(s) = s.unpack1("H*").upcase

dir = Dir.mktmpdir("dtls-interop-")
key = OpenSSL::PKey::EC.generate("prime256v1")
cert = OpenSSL::X509::Certificate.new
cert.version = 2
cert.serial = 1
cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=interop")
cert.not_before = Time.now - 3600
cert.not_after = Time.now + 3600
cert.public_key = key
cert.sign(key, "SHA256")
File.write(File.join(dir, "cert.pem"), cert.to_pem)
File.write(File.join(dir, "key.pem"), key.private_to_pem)

ctx = DTLS::Context.new
ctx.cert = cert
ctx.key = key
ctx.tlsext_use_srtp = PROFILE
ctx.max_version = DTLS::DTLS1_2_VERSION
conn = DTLS::Connection.new(ctx)

sock = UDPSocket.new
sock.bind("127.0.0.1", 0)
port = sock.addr[1]
peer = nil
out_path = File.join(dir, "openssl.out")
common = ["-dtls1_2", "-use_srtp", PROFILE, "-keymatexport", LABEL, "-keymatexportlen", "60",
          "-cert", File.join(dir, "cert.pem"), "-key", File.join(dir, "key.pem")]

if ROLE == "client"
  # OpenSSL serves on a port of its own; ours is the client.
  probe = UDPSocket.new
  probe.bind("127.0.0.1", 0)
  sport = probe.addr[1]
  probe.close
  # s_server ends the connection when its stdin ends, so it gets a pipe
  # held open until the exchange is over
  stdin_r, stdin_w = IO.pipe
  pid = Process.spawn(OPENSSL, "s_server", "-accept", "127.0.0.1:#{sport}", "-naccept", "1", *common,
                      in: stdin_r, out: out_path, err: [:child, :out])
  stdin_r.close
  sleep 0.5
  peer = Socket.sockaddr_in(sport, "127.0.0.1")
  conn.set_connect_state
else
  pid = Process.spawn(OPENSSL, "s_client", "-connect", "127.0.0.1:#{port}", *common,
                      in: File::NULL, out: out_path, err: [:child, :out])
  conn.set_accept_state
end

deadline = Time.now + 10
until conn.handshake_completed?
  if Time.now > deadline
    Process.kill("TERM", pid) rescue nil
    puts "interop #{ROLE}: handshake timed out; openssl said:"
    puts File.read(out_path)
    exit 1
  end
  conn.do_handshake(exception: false)
  conn.bio_read_all.each { |d| sock.send(d, 0, peer) } unless peer.nil?
  wait = conn.dtlsv1_get_timeout || 0.2
  if IO.select([sock], nil, nil, wait)
    data, from = sock.recvfrom(4096)
    peer = Socket.sockaddr_in(from[1], from[3]) if peer.nil?
    conn.bio_write(data)
  else
    conn.dtlsv1_handle_timeout
  end
end
conn.do_handshake(exception: false)
conn.bio_read_all.each { |d| sock.send(d, 0, peer) }

ours = hex(conn.export_keying_material(LABEL, 60))
profile = conn.selected_srtp_profile
conn.shutdown
conn.bio_read_all.each { |d| sock.send(d, 0, peer) }

# let OpenSSL's side finish and print what it exported
stdin_w.close if ROLE == "client"
done = Time.now + 5
until Process.waitpid(pid, Process::WNOHANG)
  if IO.select([sock], nil, nil, 0.1)
    data, = sock.recvfrom(4096)
    conn.bio_write(data)
    conn.read_nonblock(4096, exception: false)
    conn.bio_read_all.each { |d| sock.send(d, 0, peer) }
  end
  if Time.now > done
    Process.kill("TERM", pid)
    Process.waitpid(pid)
    break
  end
end
text = File.read(out_path)
theirs = text[/Keying material: ([0-9A-F]+)/, 1]
theirs_profile = text[/SRTP Extension negotiated, profile=(\S+)/, 1]
conn.close
sock.close

ok = !theirs.nil? && theirs == ours && profile == PROFILE
puts "interop #{ROLE}: #{ok ? "OK" : "MISMATCH"} (profile #{profile}, openssl saw #{theirs_profile.inspect})"
puts "  ours   #{ours[0, 32]}..."
puts "  theirs #{(theirs || "(none)")[0, 32]}..."
puts text unless ok
exit(ok ? 0 : 1)
