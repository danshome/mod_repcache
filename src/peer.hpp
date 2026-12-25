// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace peer {
using Byte = unsigned char;
using Id = std::array<Byte, 32>;
using Pin = std::array<Byte, 48>;
using Bytes = std::vector<Byte>;
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
using Millis = std::chrono::milliseconds;
constexpr size_t max_keys = 65536;
constexpr size_t max_frame = 82 * max_keys + 256;
constexpr size_t max_snapshot = 64 * 1024 * 1024 + 256;
constexpr uint64_t idle_seconds = 3600;
constexpr uint64_t clock_tolerance = 5;

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};
// An Error that carries the system's code (errno, or GetLastError on
// Windows) for a caller that writes it; caught as any Error.
struct SystemError : Error {
    SystemError(const char* what, uint64_t error) : Error(what), code(error) {}
    uint64_t code;
};

inline void require(bool condition, const char* reason) {
    if (!condition) throw Error(reason);
}
inline bool valid_time(uint64_t a, uint64_t b) {
    return a && b && (a > b ? a-b : b-a) <= clock_tolerance;
}
inline uint64_t utc() {
    auto t = std::chrono::system_clock::now().time_since_epoch();
    const auto n = std::chrono::duration_cast<std::chrono::seconds>(t).count();
    require(n > 0, "invalid time");
    return static_cast<uint64_t>(n);
}
// Lower-case hex of any run of bytes.
inline std::string hex(const Byte* bytes, size_t n) {
    const char alphabet[] = "0123456789abcdef";
    std::string s;
    s.reserve(2*n);
    for (size_t i=0; i<n; ++i) {
        s.push_back(alphabet[bytes[i] >> 4]);
        s.push_back(alphabet[bytes[i] & 15]);
    }
    return s;
}
inline std::string hex(std::string_view bytes) {
    return hex(reinterpret_cast<const Byte*>(bytes.data()), bytes.size());
}
template<size_t N> inline std::string hex(const std::array<Byte,N>& bytes) { return hex(bytes.data(), N); }
template<class T=Id> inline T parse_id(const std::string& value) {
    T id{};
    require(value.size()==2*id.size(), "invalid digest length");
    for (size_t i=0; i<value.size(); ++i) {
        char c=value[i];
        require((c>='0' && c<='9') || (c>='a' && c<='f'), "invalid digest");
        id[i/2]=static_cast<Byte>((id[i/2]<<4) | (c>='a' ? 10+c-'a' : c-'0'));
    }
    return id;
}

// Fixed-width, network byte order. Reject trailing fields as well as truncation.
struct Writer {
    Bytes data;
    void integer(uint64_t n, unsigned width=8) {
        require(width && width<=8 && (width==8 || !(n>>(width*8))), "integer overflow");
        for (unsigned i=width; i; --i) data.push_back(static_cast<Byte>(n>>((i-1)*8)));
    }
    template<size_t N> void id(const std::array<Byte,N>& v) { data.insert(data.end(),v.begin(),v.end()); }
};
struct Reader {
    const Bytes& bytes;
    size_t pos=0;
    explicit Reader(const Bytes& b):bytes(b) {}
    size_t left() const { return bytes.size()-pos; }
    uint64_t integer(unsigned width=8) {
        require(width && width<=8 && width<=left(), "short integer");
        uint64_t n=0;
        while (width--) n=(n<<8)|bytes[pos++];
        return n;
    }
    template<class T=Id> T id() {
        T value{};
        require(left()>=value.size(),"short digest");
        std::memcpy(value.data(),bytes.data()+pos,value.size());
        pos+=value.size();
        return value;
    }
    void finish() const { require(!left(),"unexpected data"); }
};

struct Address {
    std::string ip;
    uint16_t port;
    explicit Address(const std::string& value);
};

using SocketHandle = std::intptr_t;
constexpr SocketHandle invalid_socket = -1;
class Socket {
    SocketHandle value=invalid_socket;
public:
    Socket() = default;
    explicit Socket(SocketHandle n):value(n) {}
    ~Socket();
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept:value(other.value) { other.value=invalid_socket; }
    Socket& operator=(Socket&&) noexcept;
    SocketHandle get() const { return value; }
    void wait(bool writing, Deadline until) const;
    void send_all(const Byte* p,size_t n,Deadline until);
    size_t receive(Byte* p,size_t n,Deadline until);
    static Socket listen_on(const Address&);
    static Socket connect_to(const Address&,const Address&,Deadline);
    Socket accept_one(Deadline,std::string* remote=nullptr) const;
};

Id random_id();
Id sha256(const Bytes&);
Pin random_nonce();
Pin sha384(const Bytes&);
struct Identity {
    struct Impl;
    std::shared_ptr<Impl> key;
    Pin pin{};
    // Private keys never enter the wire format. The platform owns their storage.
    static Identity create(const std::string& directory, const std::string& name);
    static Identity open(const std::string& directory, const std::string& name);
    static void remove(const std::string& directory, const std::string& name);
};

class Channel {
    struct Impl;
    std::unique_ptr<Impl> impl;
    Pin fingerprint{};
public:
    // The initial pairing conversation is limited to public commitments.
    // Every data connection requires an exact peer pin.
    enum class Purpose { Pair, Data };
    Channel(Socket&& socket, const Identity& identity, bool server, Purpose purpose,
            const Pin& expected, Deadline until, const Pin& pending={});
    ~Channel();
    const Pin& remote() const { return fingerprint; }
    void write(const Bytes&, Deadline);
    Bytes read(Deadline,size_t maximum=max_frame);
};
} // namespace peer
