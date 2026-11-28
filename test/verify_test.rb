# The checks a connection makes while the handshake can still refuse: the
# peer's certificate against the fingerprint the signalling carried, and an
# SRTP profile in common. A failed check fails this side's handshake before
# Finished, and the alert it queues fails the peer's too (bad_certificate for
# a fingerprint, handshake_failure for SRTP), so neither side sees the
# connection up.
require "dtls"

def context(name, srtp: "SRTP_AES128_CM_SHA1_80", require_srtp: false)
  ctx = DTLS::Context.new.generate_certificate(name)
  ctx.tlsext_use_srtp = srtp unless srtp.nil?
  ctx.require_srtp = require_srtp
  ctx.max_version = DTLS::DTLS1_2_VERSION
  ctx
end

# Pumps both ways until both finish or one fails; a failed side's queued
# datagrams (its alert) still go to the other.
def run(client, server)
  out = {client => nil, server => nil}
  8.times do
    [[client, server], [server, client]].each do |from, to|
      next unless out[from].nil?
      begin
        from.do_handshake(exception: false)
      rescue DTLS::Error => e
        out[from] = e.message
      end
      from.bio_read_all.each { |d| to.bio_write(d) }
    end
  end
  [client, server].map do |c|
    m = out[c]
    if m.nil?
      c.handshake_completed? ? :up : :waiting
    elsif m.include?("alert bad certificate")
      :got_bad_certificate
    elsif m.include?("alert handshake failure")
      :got_handshake_failure
    elsif m.include?("did not return a certificate")
      :no_peer_certificate
    else
      m
    end
  end
end

def pair(sctx, cctx)
  [DTLS::Connection.new(cctx).set_connect_state, DTLS::Connection.new(sctx).set_accept_state]
end

sctx = context("server")
cctx = context("client")
sctx.require_peer_cert = true

# both sides expect the fingerprints the other announced, in both spellings
client, server = pair(sctx, cctx)
client.expected_peer_fingerprint = sctx.fingerprint
server.expected_peer_fingerprint = "sha-256 " + cctx.fingerprint
p run(client, server)

# any one of several matches
client, server = pair(sctx, cctx)
client.expected_peer_fingerprint = ["sha-1 " + cctx.fingerprint("sha-1"), "sha-256 " + sctx.fingerprint]
p run(client, server)

# the server expects another certificate than the client's
other = context("other")
client, server = pair(sctx, cctx)
server.expected_peer_fingerprint = other.fingerprint
p run(client, server)

# the client expects another certificate than the server's
client, server = pair(sctx, cctx)
client.expected_peer_fingerprint = other.fingerprint
p run(client, server)

# an expected fingerprint makes the server ask for a certificate: a client
# without one is refused
plain = DTLS::Context.new
s2 = context("s2")
client, server = pair(s2, plain)
server.expected_peer_fingerprint = cctx.fingerprint
p run(client, server)[1]

# malformed fingerprints
conn = DTLS::Connection.new(cctx)
["AB:CD", "sha-512 " + cctx.fingerprint, "md0 AB", "ZZ" + cctx.fingerprint[2, 93]].each do |bad|
  begin
    conn.expected_peer_fingerprint = bad
    p :accepted
  rescue DTLS::Error => e
    p e.message
  end
end

# SRTP: the server requires it, the client offers another profile
client, server = pair(context("s", require_srtp: true), context("c", srtp: "SRTP_AEAD_AES_256_GCM"))
p run(client, server)
# ... or none at all
client, server = pair(context("s", require_srtp: true), context("c", srtp: nil))
p run(client, server)
# the client requires it, the server offers none
client, server = pair(context("s", srtp: nil), context("c", require_srtp: true))
p run(client, server)
# required on both sides and agreed
client, server = pair(context("s", require_srtp: true), context("c", require_srtp: true))
p run(client, server)
p [server.selected_srtp_profile, client.selected_srtp_profile]
