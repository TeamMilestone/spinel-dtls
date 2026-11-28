# dtls: DTLS over datagrams the program carries, for Spinel.
#
# A DTLS connection here owns no socket. The program reads its UDP socket
# itself, hands the DTLS datagrams in with Connection#bio_write and sends
# what Connection#bio_read hands out. That is the shape DTLS-SRTP (RFC 5764)
# needs, where one UDP port carries STUN, DTLS and SRTP told apart by their
# first byte (RFC 7983): every WebRTC endpoint, and SIP media servers.
#
# The names follow OpenSSL's, and CRuby's openssl where it has one
# (export_keying_material, peer_cert, min_version=, max_version=); the
# shape is the one proposed to ruby/openssl in ruby/openssl#1169.
require "openssl"

module DTLS
  VERSION = "0.3.1"

  # protocol versions, as OpenSSL numbers them, for min_version= / max_version=
  DTLS1_VERSION = 0xFEFF
  DTLS1_2_VERSION = 0xFEFD

  class Error < StandardError; end

  # Raised by do_handshake and read_nonblock (with exception: true) when
  # they wait for the peer's datagrams.
  class WaitReadable < Error; end

  # Raised by do_handshake (exception: true) while the peer's flight is held
  # for its fingerprint (Context#require_peer_fingerprint=).
  class WaitFingerprint < WaitReadable; end

  module Native
    ffi_lib "ssl"
    ffi_lib "crypto"

    ffi_func :dtls_last_error, [], :str

    ffi_func :dtls_ctx_new, [], :ptr
    ffi_func :dtls_ctx_free, [:ptr], :void
    ffi_func :dtls_ctx_use_cert, [:ptr, :binstr, :size_t], :int
    ffi_func :dtls_ctx_use_key, [:ptr, :binstr, :size_t], :int
    ffi_func :dtls_ctx_generate, [:ptr, :str, :long], :int
    ffi_func :dtls_ctx_use_srtp, [:ptr, :str], :int
    ffi_func :dtls_ctx_versions, [:ptr, :long, :long], :int
    ffi_func :dtls_ctx_require_peer_cert, [:ptr, :long], :void
    ffi_func :dtls_ctx_fingerprint, [:ptr, :str], :str
    ffi_func :dtls_ctx_cert_der, [:ptr], :binstr

    ffi_func :dtls_conn_new, [:ptr, :long, :long], :ptr
    ffi_func :dtls_conn_expect_fingerprint, [:ptr, :str, :str], :int
    ffi_func :dtls_conn_clear_expected, [:ptr], :void
    ffi_func :dtls_conn_awaiting_fingerprint, [:ptr], :int
    ffi_func :dtls_conn_free, [:ptr], :void
    ffi_func :dtls_conn_accept_state, [:ptr], :void
    ffi_func :dtls_conn_connect_state, [:ptr], :void
    ffi_func :dtls_conn_set_mtu, [:ptr, :long], :int
    ffi_func :dtls_conn_feed, [:ptr, :binstr, :size_t], :int
    ffi_func :dtls_conn_pending, [:ptr], :int
    ffi_func :dtls_conn_take, [:ptr], :binstr
    ffi_func :dtls_conn_handshake, [:ptr], :int
    ffi_func :dtls_conn_finished, [:ptr], :int
    ffi_func :dtls_conn_timeout, [:ptr], :double
    ffi_func :dtls_conn_handle_timeout, [:ptr], :int
    ffi_func :dtls_conn_srtp_profile, [:ptr], :str
    ffi_func :dtls_conn_export, [:ptr, :binstr, :size_t, :binstr, :size_t, :long, :size_t], :binstr
    ffi_func :dtls_conn_peer_cert_der, [:ptr], :binstr
    ffi_func :dtls_conn_peer_fingerprint, [:ptr, :str], :str
    ffi_func :dtls_conn_version, [:ptr], :str
    ffi_func :dtls_conn_cipher, [:ptr], :str
    ffi_func :dtls_conn_write, [:ptr, :binstr, :size_t], :long
    ffi_func :dtls_conn_read, [:ptr, :size_t], :binstr
    ffi_func :dtls_conn_state, [], :int
    ffi_func :dtls_conn_shutdown, [:ptr], :int
  end

  # SDP writes the digest "sha-256"; OpenSSL names it "SHA256".
  def self.digest_name(digest)
    digest.to_s.delete("-").upcase
  end

  def self.raise_error(what)
    detail = Native.dtls_last_error
    raise Error, detail.empty? ? what : detail
  end

  # What every connection made from it shares: the certificate and key it
  # presents, the SRTP profiles it offers, the protocol versions, and whether
  # it asks for the peer's certificate. DTLS_method() underneath.
  class Context
    def initialize
      @ctx = Native.dtls_ctx_new
      DTLS.raise_error("SSL_CTX_new") if @ctx.nil?
      @min_version = 0
      @max_version = 0
      @require_srtp = false
      @require_peer_fingerprint = false
    end

    # An OpenSSL::X509::Certificate, or its DER or PEM as a String.
    def cert=(cert)
      der = cert.is_a?(String) ? cert : cert.to_der
      DTLS.raise_error("certificate") if Native.dtls_ctx_use_cert(handle, der, der.bytesize) != 1
      cert
    end

    # An OpenSSL::PKey, or its DER or PEM as a String. Set after cert=, it is
    # checked against the certificate.
    def key=(key)
      der = key.is_a?(String) ? key : key.private_to_der
      DTLS.raise_error("private key") if Native.dtls_ctx_use_key(handle, der, der.bytesize) != 1
      key
    end

    # A new P-256 key and a self-signed certificate on it, valid from a day
    # ago for `days` days, as a WebRTC endpoint makes for itself. Its
    # fingerprint goes into the SDP (#fingerprint).
    def generate_certificate(common_name = "dtls", days: 30)
      DTLS.raise_error("generate_certificate") if Native.dtls_ctx_generate(handle, common_name, days) != 1
      self
    end

    # The certificate this context presents, or nil.
    def cert
      der = Native.dtls_ctx_cert_der(handle)
      der.empty? ? nil : OpenSSL::X509::Certificate.new(der)
    end

    # "SRTP_AES128_CM_SHA1_80" or several, colon-separated, in preference
    # order (SSL_CTX_set_tlsext_use_srtp).
    def tlsext_use_srtp=(profiles)
      DTLS.raise_error("tlsext_use_srtp=") if Native.dtls_ctx_use_srtp(handle, profiles) != 1
      profiles
    end

    # DTLS1_VERSION or DTLS1_2_VERSION; nil leaves OpenSSL's bound. A
    # browser speaks DTLS 1.2 for WebRTC; two OpenSSL 3.5+ peers may
    # otherwise agree on DTLS 1.3, whose first flight is larger.
    def min_version=(version)
      @min_version = version.nil? ? 0 : version
      apply_versions
      version
    end

    def max_version=(version)
      @max_version = version.nil? ? 0 : version
      apply_versions
      version
    end

    # Ask the peer for a certificate and fail the handshake without one, but
    # accept any chain: DTLS-SRTP peers present self-signed certificates,
    # checked against the SDP fingerprint after the handshake
    # (Connection#peer_fingerprint).
    def require_peer_cert=(on)
      Native.dtls_ctx_require_peer_cert(handle, on ? 1 : 0)
      on
    end

    # Refuse a peer with no SRTP profile in common, during the handshake: a
    # server answers such a ClientHello with handshake_failure, and a client
    # refuses a ServerHello that selected none when the server's certificate
    # arrives. Without it a handshake can complete with
    # Connection#selected_srtp_profile nil. Applies to connections made
    # after it is set.
    def require_srtp=(on)
      @require_srtp = on ? true : false
      on
    end

    def require_srtp?
      @require_srtp
    end

    # Every connection checks the peer's certificate against a fingerprint
    # it is given with Connection#expected_peer_fingerprint=, and its
    # handshake waits for one: the part of the peer's flight that carries
    # the certificate is held, do_handshake answers :wait_fingerprint, and
    # the fingerprint, once given, releases the flight into the handshake,
    # which refuses a mismatch with bad_certificate. For a fingerprint that
    # may arrive after the peer's first datagrams, as an SDP answer can
    # arrive after the ClientHello (RFC 5763 5). Asks for the peer's
    # certificate (require_peer_cert). Applies to connections made after it.
    def require_peer_fingerprint=(on)
      @require_peer_fingerprint = on ? true : false
      self.require_peer_cert = true if on
      on
    end

    def require_peer_fingerprint?
      @require_peer_fingerprint
    end

    # This context's certificate's fingerprint as SDP's a=fingerprint
    # spells it: "AB:CD:...". "" without a certificate.
    def fingerprint(digest = "sha-256")
      Native.dtls_ctx_fingerprint(handle, DTLS.digest_name(digest))
    end

    # Releases the context; connections made from it keep their own reference.
    def free
      Native.dtls_ctx_free(@ctx) unless @ctx.nil?
      @ctx = nil
      nil
    end

    def handle
      raise Error, "context is freed" if @ctx.nil?
      @ctx
    end

    private

    def apply_versions
      DTLS.raise_error("protocol version") if Native.dtls_ctx_versions(handle, @min_version, @max_version) != 1
    end
  end

  # One DTLS endpoint over two queues of whole datagrams. The program pumps
  # them: what arrived goes in with #bio_write, what is to be sent comes out
  # of #bio_read, and #dtlsv1_get_timeout says when to call
  # #dtlsv1_handle_timeout if nothing arrives.
  class Connection
    # The largest datagram OpenSSL is to send; 1200 is WebRTC's usual.
    def initialize(context, mtu: 1200)
      flags = (context.require_srtp? ? 1 : 0) + (context.require_peer_fingerprint? ? 2 : 0)
      @conn = Native.dtls_conn_new(context.handle, mtu, flags)
      DTLS.raise_error("SSL_new") if @conn.nil?
    end

    # The server's role (SDP a=setup:passive) ...
    def set_accept_state
      Native.dtls_conn_accept_state(handle)
      self
    end

    # ... or the client's (a=setup:active).
    def set_connect_state
      Native.dtls_conn_connect_state(handle)
      self
    end

    # The fingerprint the peer's certificate must have, from the remote
    # description: "AB:CD:..." (SHA-256), or SDP's whole a=fingerprint value
    # "sha-256 AB:CD:...", or an Array of them (any one matching is enough).
    # The peer must then present a certificate, and one that matches none
    # fails the handshake while it can still refuse: the peer gets a
    # bad_certificate alert (RFC 5763) instead of seeing the connection up.
    # Set it before the peer's certificate arrives, or with the context's
    # require_peer_fingerprint whenever it is known. Set where it can no
    # longer be checked -- the handshake complete, the certificate already
    # verified, or a server's first flight sent without asking for one --
    # it raises DTLS::Error rather than check nothing.
    def expected_peer_fingerprint=(value)
      list = value.is_a?(Array) ? value : [value]
      raise ArgumentError, "no fingerprint given" if list.empty?
      Native.dtls_conn_clear_expected(handle)
      list.each do |fp|
        sp = fp.index(" ")
        digest = sp.nil? ? "sha-256" : fp[0, sp]
        hex = sp.nil? ? fp : fp[sp + 1, fp.length - sp - 1].strip
        if Native.dtls_conn_expect_fingerprint(handle, DTLS.digest_name(digest), hex) != 1
          DTLS.raise_error("expected_peer_fingerprint=")
        end
      end
      value
    end

    def mtu=(mtu)
      Native.dtls_conn_set_mtu(handle, mtu)
      mtu
    end

    # A datagram that arrived from the peer.
    def bio_write(datagram)
      raise Error, "bio_write failed" if Native.dtls_conn_feed(handle, datagram, datagram.bytesize) != 1
      datagram.bytesize
    end

    # The next datagram to send to the peer, or nil when there is none.
    def bio_read
      d = Native.dtls_conn_take(handle)
      d.empty? ? nil : d
    end

    # Every datagram waiting to be sent.
    def bio_read_all
      out = []
      while Native.dtls_conn_pending(handle) > 0
        out << Native.dtls_conn_take(handle)
      end
      out
    end

    # Runs the handshake as far as the datagrams so far allow: true once it
    # is done; until then :wait_readable with exception: false, and
    # DTLS::WaitReadable otherwise (:wait_fingerprint and
    # DTLS::WaitFingerprint while the peer's flight waits for its
    # fingerprint). A failure raises DTLS::Error either way;
    # the alert that tells the peer is then waiting in #bio_read. Drain
    # #bio_read after each call, failed or not.
    def do_handshake(exception: true)
      rc = Native.dtls_conn_handshake(handle)
      return true if rc == 1
      DTLS.raise_error("handshake") if rc < 0
      if rc == 2
        raise WaitFingerprint, "the handshake waits for the peer's fingerprint" if exception
        return :wait_fingerprint
      end
      raise WaitReadable, "the handshake waits for the peer" if exception
      :wait_readable
    end

    # The peer's flight is held until expected_peer_fingerprint= is given
    # (Context#require_peer_fingerprint=).
    def waiting_for_fingerprint?
      Native.dtls_conn_awaiting_fingerprint(handle) == 1
    end

    def handshake_completed?
      Native.dtls_conn_finished(handle) == 1
    end

    # Seconds until a retransmit is due, or nil when no timer runs.
    def dtlsv1_get_timeout
      t = Native.dtls_conn_timeout(handle)
      t < 0 ? nil : t
    end

    # Retransmits the last flight if its timer ran out: true when it did.
    # Drain #bio_read after it.
    def dtlsv1_handle_timeout
      rc = Native.dtls_conn_handle_timeout(handle)
      DTLS.raise_error("dtlsv1_handle_timeout") if rc < 0
      rc == 1
    end

    # "SRTP_AES128_CM_SHA1_80" or another profile both sides offered, nil
    # when none was agreed.
    def selected_srtp_profile
      p = Native.dtls_conn_srtp_profile(handle)
      p.empty? ? nil : p
    end

    # RFC 5705 keying material, as CRuby's SSLSocket#export_keying_material:
    # for DTLS-SRTP, export_keying_material("EXTRACTOR-dtls_srtp", 60) with
    # the AES-CM profiles gives both directions' keys and salts.
    def export_keying_material(label, length, context = nil)
      ctx = context.nil? ? "" : context
      km = Native.dtls_conn_export(handle, label, label.bytesize, ctx, ctx.bytesize,
                                   context.nil? ? 0 : 1, length)
      DTLS.raise_error("export_keying_material") if km.empty? && length > 0
      km
    end

    # The peer's certificate (OpenSSL::X509::Certificate), or nil.
    def peer_cert
      der = Native.dtls_conn_peer_cert_der(handle)
      der.empty? ? nil : OpenSSL::X509::Certificate.new(der)
    end

    # The peer's certificate's fingerprint as SDP spells it, to compare with
    # the remote description's a=fingerprint; "" without a certificate.
    def peer_fingerprint(digest = "sha-256")
      Native.dtls_conn_peer_fingerprint(handle, DTLS.digest_name(digest))
    end

    # "DTLSv1.2", once the handshake is done.
    def version
      Native.dtls_conn_version(handle)
    end

    def cipher
      Native.dtls_conn_cipher(handle)
    end

    # Application data, as records waiting in #bio_read.
    def write(data)
      n = Native.dtls_conn_write(handle, data, data.bytesize)
      DTLS.raise_error("write") if n < 0
      n
    end

    # Application data from the datagrams handed in so far: a String; with
    # nothing to read, :wait_readable (exception: false) or
    # DTLS::WaitReadable; nil once the peer's close_notify arrived.
    def read_nonblock(maxlen, exception: true)
      data = Native.dtls_conn_read(handle, maxlen)
      state = Native.dtls_conn_state
      return data if state == 0
      return nil if state == 2
      DTLS.raise_error("read") if state == 3
      raise WaitReadable, "no application data" if exception
      :wait_readable
    end

    # Queues close_notify for #bio_read; true once the peer's has arrived too.
    def shutdown
      Native.dtls_conn_shutdown(handle) == 1
    end

    # Releases the connection.
    def close
      Native.dtls_conn_free(@conn) unless @conn.nil?
      @conn = nil
      nil
    end

    def closed?
      @conn.nil?
    end

    def handle
      raise Error, "connection is closed" if @conn.nil?
      @conn
    end
  end

end
