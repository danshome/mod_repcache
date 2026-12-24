// SPDX-License-Identifier: Apache-2.0
// Included in namespace peer alongside the Channel implementation.
struct Stream::Impl {
    static constexpr size_t output_mark = 65536; // send() needs less than this waiting
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context{SSL_CTX_new(TLS_method()), SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> session{nullptr, SSL_free};
    BIO *input = nullptr, *output = nullptr; // owned by session
    Identity identity;
    bool server;
    Pin expected, pending, fingerprint{};
    size_t limit;
    bool eof = false, failed = false;
    std::exception_ptr fault; // met behind a frame that receive() handed out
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
        // Return after each control record so that advance() can check what
        // OpenSSL queued in reply before it reads another one.
        SSL_clear_mode(ssl, SSL_MODE_AUTO_RETRY);
        if (server) SSL_set_accept_state(ssl); else SSL_set_connect_state(ssl);
        advance(); // produce the client's first flight without waiting for input
    }

    bool complete() const { return !body.empty() && used == body.size(); }

    // Size of one frame of the largest size once encrypted. Our writer sends
    // the 8-byte header separately, then 16 KiB chunks. Each TLS 1.3 record
    // adds a 5-byte header, type and 16-byte tag.
    uint64_t encrypted_frame() const {
        const uint64_t records = 1 + (uint64_t{limit} + 16383) / 16384;
        return 8 + uint64_t{limit} + 22 * records;
    }

    // The first exception leaves the TLS state unknown, so refuse all later work.
    template<class F> void run(F action) {
        if (fault) std::rethrow_exception(std::exchange(fault, nullptr));
        require(!failed, "stream failed");
        try { action(); }
        catch (...) { failed = true; throw; }
    }

    // False once the peer has closed the TLS session.
    bool wait_for_input(int result) {
        int error = SSL_get_error(session.get(), result);
        if (error == SSL_ERROR_ZERO_RETURN) {
            eof = true;
            return false;
        }
        require(error == SSL_ERROR_WANT_READ, "TLS failure");
        return true;
    }

    void advance() {
        // Socket EOF stops new input but receive() can still drain complete
        // frames that were already in the TLS buffers when EOF arrived.
        if (complete()) return;
        auto* ssl = session.get();
        if (fingerprint == Pin{}) {
            ERR_clear_error();
            int n = SSL_do_handshake(ssl);
            if (n != 1) {
                wait_for_input(n);
                return;
            }
            auto pin = check_peer(ssl, identity, server, Channel::Purpose::Data, expected, pending);
            // A client may ask for records as small as 512 bytes. Their overhead
            // would take our own frames past what encrypted_frame() allows for.
            require(SSL_SESSION_get_max_fragment_length(SSL_get0_session(ssl)) ==
                    TLSEXT_max_fragment_length_DISABLED, "unexpected fragment length");
            fingerprint = pin;
            identity = {};
        }
        while (!complete()) {
            auto& dest = body.empty() ? header : body;
            auto count = std::min<size_t>(16384, dest.size() - used);
            ERR_clear_error();
            int n = SSL_read(ssl, dest.data() + used, static_cast<int>(count));
            if (n <= 0) {
                if (!wait_for_input(n)) return;
                // Every KeyUpdate request is answered from inside SSL_read. A
                // peer that floods them and does not read our answers must not
                // grow the output past what send() alone can leave there.
                require(BIO_ctrl_pending(output) < output_mark + encrypted_frame(),
                        "too much encrypted output");
                if (!BIO_ctrl_pending(input)) return;
                continue;
            }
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
    impl->run([&] {
        if (!n) {
            impl->eof = true;
            return;
        }
        // While one frame waits, allow one more in encrypted form plus one feed.
        require(!closed() && data && n <= 16384 &&
                BIO_ctrl_pending(impl->input) <= impl->encrypted_frame() + (16384 - n),
                "invalid encrypted input");
        require(BIO_write(impl->input, data, static_cast<int>(n)) == static_cast<int>(n),
                "invalid encrypted input");
        impl->advance();
    });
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
bool Stream::failed() const { return impl->failed; }
bool Stream::can_send() const {
    return !impl->failed && established() && !closed() && pending_out() < Impl::output_mark;
}

void Stream::send(const Byte* frame, size_t n) {
    impl->run([&] {
        require(frame && n && n <= impl->limit, "invalid frame size");
        require(can_send(), "stream not ready");
        Writer header;
        header.integer(0x52435002, 4);
        header.integer(n, 4);
        impl->write(header.data.data(), header.data.size());
        impl->write(frame, n);
    });
}

bool Stream::receive(Bytes& frame) {
    bool taken = false;
    impl->run([&] {
        if (!impl->complete()) return;
        frame = std::move(impl->body);
        impl->body.clear();
        impl->used = 0;
        taken = true;
        // The frame is good whatever follows it, so a fault waits for the next call.
        try { impl->advance(); }
        catch (...) {
            impl->fault = std::current_exception();
            impl->failed = true;
        }
    });
    return taken;
}
