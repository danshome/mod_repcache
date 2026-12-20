// SPDX-License-Identifier: Apache-2.0
// Included in namespace peer alongside the Channel implementation.
struct Stream::Impl {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context{SSL_CTX_new(TLS_method()), SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> session{nullptr, SSL_free};
    BIO *input = nullptr, *output = nullptr; // owned by session
    Identity identity;
    bool server;
    Pin expected, pending, fingerprint{};
    size_t limit;
    bool eof = false;
    Bytes header = Bytes(8), body;
    size_t used = 0;

    Impl(const Identity& id, bool listening, const Pin& current, const Pin& successor, size_t maximum)
        : identity(id), server(listening), expected(current), pending(successor), limit(maximum) {
        require(limit && limit <= UINT32_MAX, "invalid frame size");
        configure(context.get(), identity);
        session.reset(SSL_new(context.get()));
        auto* ssl = session.get();
        require(ssl != nullptr, "TLS allocation failed");
        Owned<BIO,BIO_free> in(BIO_new(BIO_s_mem())), out(BIO_new(BIO_s_mem()));
        require(in && out, "TLS buffers unavailable");
        input = in.release();
        output = out.release();
        SSL_set_bio(ssl, input, output);
        if (server) SSL_set_accept_state(ssl); else SSL_set_connect_state(ssl);
        advance(); // produce the client's first flight without waiting for input
    }

    bool complete() const { return !body.empty() && used == body.size(); }

    void wait_for_input(int result) {
        int error = SSL_get_error(session.get(), result);
        if (error == SSL_ERROR_ZERO_RETURN) eof = true;
        else require(error == SSL_ERROR_WANT_READ, "TLS failure");
    }

    void advance() {
        // Socket EOF stops new input but receive() can still drain complete
        // frames that were already in the TLS buffers when EOF arrived.
        if (complete()) return;
        auto* ssl = session.get();
        if (fingerprint == Pin{}) {
            ERR_clear_error();
            int n = SSL_do_handshake(ssl);
            if (n != 1) return wait_for_input(n);
            fingerprint = check_peer(ssl, identity, server, Channel::Purpose::Data, expected, pending);
            identity = {};
        }
        while (!complete()) {
            auto& dest = body.empty() ? header : body;
            auto count = std::min<size_t>(16384, dest.size() - used);
            ERR_clear_error();
            int n = SSL_read(ssl, dest.data() + used, static_cast<int>(count));
            if (n <= 0) return wait_for_input(n);
            used += n;
            if (body.empty() && used == header.size()) {
                Reader r(header);
                require(r.integer(4) == 0x52435002, "unknown protocol");
                auto len = static_cast<size_t>(r.integer(4));
                require(len && len <= limit, "invalid frame length");
                body.resize(len);
                used = 0;
            }
        }
    }

    void write(const Byte* p, size_t n) {
        while (n) {
            ERR_clear_error();
            int sent = SSL_write(session.get(), p, static_cast<int>(std::min<size_t>(n, 16384)));
            require(sent > 0, "TLS failure");
            p += sent;
            n -= sent;
        }
    }
};

Stream::Stream(const Identity& id, bool server, const Pin& expected, const Pin& pending, size_t limit)
    : impl(std::make_unique<Impl>(id, server, expected, pending, limit)) {}
Stream::~Stream() = default;

void Stream::feed(const Byte* data, size_t n) {
    if (!n) {
        impl->eof = true;
        return;
    }
    // While one frame waits, allow one more in encrypted form plus one
    // feed. Our writer sends the 8-byte header separately, then 16 KiB
    // chunks. Each TLS 1.3 record adds a 5-byte header, type and 16-byte tag.
    const uint64_t records = 1 + (uint64_t{impl->limit} + 16383) / 16384;
    const uint64_t encrypted = 8 + uint64_t{impl->limit} + 22 * records;
    require(!closed() && data && n <= 16384 &&
            BIO_ctrl_pending(impl->input) <= encrypted + (16384 - n), "invalid encrypted input");
    require(BIO_write(impl->input, data, static_cast<int>(n)) == static_cast<int>(n),
            "invalid encrypted input");
    impl->advance();
}

size_t Stream::pending_out() const { return BIO_ctrl_pending(impl->output); }
size_t Stream::take_out(Byte* into, size_t max) {
    if (!max || !pending_out()) return 0;
    int n = BIO_read(impl->output, into, static_cast<int>(std::min<size_t>(max, INT_MAX)));
    require(n > 0, "invalid encrypted output");
    return static_cast<size_t>(n);
}

bool Stream::established() const { return impl->fingerprint != Pin{}; }
const Pin& Stream::remote() const { return impl->fingerprint; }
bool Stream::closed() const { return impl->eof; }
bool Stream::can_send() const { return established() && !closed() && pending_out() < 65536; }

void Stream::send(const Byte* frame, size_t n) {
    require(frame && n && n <= impl->limit, "invalid frame size");
    require(can_send(), "stream not ready");
    Writer header;
    header.integer(0x52435002, 4);
    header.integer(n, 4);
    impl->write(header.data.data(), header.data.size());
    impl->write(frame, n);
}

bool Stream::receive(Bytes& frame) {
    if (!impl->complete()) return false;
    frame = std::move(impl->body);
    impl->body.clear();
    impl->used = 0;
    impl->advance();
    return true;
}
