#pragma once

// Standard C++20 Runtime Header for the Jew++ Systems Language (<בית_כנסת>)
// Implements checked Shekel currency arithmetic, deterministic Tea-Bag Object Pool
// memory reclamation, cryptographic primitives (BLAKE3, SHA-256, SHA-512, RFC 8032 Ed25519,
// Base58Check), non-blocking TCP sockets, binary framing, and host telemetry.

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#ifdef _WIN32
#ifndef FD_SETSIZE
#define FD_SETSIZE 1024
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <conio.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#endif
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace beit_knesset {

inline void init_console() {
#ifdef _WIN32
    SetConsoleOutputCP(65001);
    SetConsoleCP(65001);
#endif
}

inline std::optional<std::string> read_env_var(const char* name) {
#ifdef _MSC_VER
    char* buf = nullptr;
    size_t len = 0;
    if (_dupenv_s(&buf, &len, name) == 0 && buf != nullptr) {
        std::string val(buf);
        std::free(buf);
        return val;
    }
    return std::nullopt;
#else
    if (const char* env = std::getenv(name)) {
        return std::string(env);
    }
    return std::nullopt;
#endif
}

// ============================================================================
// Deterministic Thread Suspension & State Mutation Guard (שבת)
// ============================================================================

inline std::atomic<int> g_shabbat_depth{0};

inline void assert_not_shabbat(const char* what) {
    if (g_shabbat_depth.load(std::memory_order_seq_cst) > 0) {
        std::cerr << "\nERR_SHABBAT_CONCURRENCY_VIOLATION: Mutable state operation '" << what
                  << "' attempted during active שבת suspension epoch.\n"
                  << std::flush;
        std::abort();
    }
}

struct ShabbatGuard {
    ShabbatGuard() { g_shabbat_depth.fetch_add(1, std::memory_order_seq_cst); }
    ~ShabbatGuard() { g_shabbat_depth.fetch_sub(1, std::memory_order_seq_cst); }
    ShabbatGuard(const ShabbatGuard&) = delete;
    ShabbatGuard& operator=(const ShabbatGuard&) = delete;
};

inline void shabbat(int64_t milliseconds) {
    ShabbatGuard guard;
    if (milliseconds > 0) {
        auto wake_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        std::this_thread::sleep_until(wake_at);
    }
}

template <typename T>
class SharedState {
public:
    SharedState() = default;
    explicit SharedState(T initial) : value_(std::move(initial)) {}

    T get() const {
        std::lock_guard<std::mutex> lock(mu_);
        return value_;
    }

    void set(T next) {
        assert_not_shabbat("SharedState::set");
        std::lock_guard<std::mutex> lock(mu_);
        assert_not_shabbat("SharedState::set");
        value_ = std::move(next);
    }

    template <typename Fn>
    void mutate(Fn&& fn) {
        assert_not_shabbat("SharedState::mutate");
        std::lock_guard<std::mutex> lock(mu_);
        assert_not_shabbat("SharedState::mutate");
        fn(value_);
    }

private:
    mutable std::mutex mu_;
    T value_{};
};

// ============================================================================
// Tri-State Kleene Boolean Logic (בוליאני: אמת / שקר / אולי)
// ============================================================================

class TriBool {
public:
    enum class State : uint8_t {
        Sheker = 0, // שקר (False)
        Emet = 1,   // אמת (True)
        Ulai = 2    // אולי (Indeterminate)
    };

    constexpr TriBool() : state_(State::Sheker) {}
    constexpr explicit TriBool(State s) : state_(s) {}

    static constexpr TriBool Emet() { return TriBool(State::Emet); }
    static constexpr TriBool Sheker() { return TriBool(State::Sheker); }
    static constexpr TriBool Ulai() { return TriBool(State::Ulai); }
    static constexpr TriBool from_bool(bool b) { return b ? Emet() : Sheker(); }

    constexpr State state() const { return state_; }

    constexpr TriBool operator!() const {
        switch (state_) {
            case State::Emet: return Sheker();
            case State::Sheker: return Emet();
            case State::Ulai: return Ulai();
        }
        return Ulai();
    }

    constexpr TriBool operator&&(const TriBool& rhs) const {
        if (state_ == State::Sheker || rhs.state_ == State::Sheker) return Sheker();
        if (state_ == State::Emet && rhs.state_ == State::Emet) return Emet();
        return Ulai();
    }

    constexpr TriBool operator||(const TriBool& rhs) const {
        if (state_ == State::Emet || rhs.state_ == State::Emet) return Emet();
        if (state_ == State::Sheker && rhs.state_ == State::Sheker) return Sheker();
        return Ulai();
    }

    constexpr TriBool operator==(const TriBool& rhs) const {
        return from_bool(state_ == rhs.state_);
    }

    constexpr TriBool operator!=(const TriBool& rhs) const {
        return from_bool(state_ != rhs.state_);
    }

    bool to_bool_existential(const char* /*context*/ = "condition") const {
        if (state_ == State::Emet) return true;
        if (state_ == State::Sheker) return false;

        thread_local std::mt19937_64 rng = []() {
            uint64_t seed = 0;
            bool has_seed = false;
            if (auto env = read_env_var("JEWPP_EXISTENTIAL_SEED")) {
                char* endp = nullptr;
                seed = std::strtoull(env->c_str(), &endp, 10);
                has_seed = (endp != env->c_str());
            }
            if (!has_seed) {
                std::random_device rd;
                seed = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
            }
            return std::mt19937_64(seed);
        }();
        return (rng() & 1ULL) != 0;
    }

    friend std::ostream& operator<<(std::ostream& os, const TriBool& tb) {
        switch (tb.state_) {
            case State::Emet:
                return os << "\327\220\327\236\327\252";
            case State::Sheker:
                return os << "\327\251\327\247\327\250";
            case State::Ulai:
                return os << "\327\220\327\225\327\234\327\231";
        }
        return os;
    }

private:
    State state_;
};

// ============================================================================
// Fixed-Point Currency Type in Agorot (שקל = uint64_t, 1 SHK = 100 AGR)
// ============================================================================

class Shekel {
public:
    constexpr Shekel() : value_(0) {}
    constexpr explicit Shekel(uint64_t v) : value_(v) {}

    static Shekel from_signed(int64_t v) {
        if (v < 0) {
            panic("ERR_SHEKEL_ARITHMETIC_UNDERFLOW: Negative signed literal assigned to unsigned Shekel type");
        }
        return Shekel(static_cast<uint64_t>(v));
    }

    constexpr uint64_t raw() const { return value_; }

    int64_t to_signed() const {
        if (value_ > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            panic("ERR_SHEKEL_ARITHMETIC_OVERFLOW: Shekel magnitude exceeds signed int64_t range");
        }
        return static_cast<int64_t>(value_);
    }

    Shekel operator+(const Shekel& rhs) const {
        if (rhs.value_ > std::numeric_limits<uint64_t>::max() - value_) {
            panic("ERR_SHEKEL_ARITHMETIC_OVERFLOW: uint64_t addition overflow");
        }
        return Shekel(value_ + rhs.value_);
    }

    Shekel operator-(const Shekel& rhs) const {
        if (rhs.value_ > value_) {
            panic("ERR_SHEKEL_ARITHMETIC_UNDERFLOW: uint64_t subtraction underflow");
        }
        return Shekel(value_ - rhs.value_);
    }

    Shekel operator*(const Shekel& rhs) const {
        if (value_ == 0 || rhs.value_ == 0) return Shekel(0);
        if (value_ > std::numeric_limits<uint64_t>::max() / rhs.value_) {
            panic("ERR_SHEKEL_ARITHMETIC_OVERFLOW: uint64_t multiplication overflow");
        }
        return Shekel(value_ * rhs.value_);
    }

    Shekel operator/(const Shekel& rhs) const {
        if (rhs.value_ == 0) panic("ERR_SHEKEL_DIVISION_BY_ZERO: Division by zero");
        return Shekel(value_ / rhs.value_);
    }

    Shekel operator%(const Shekel& rhs) const {
        if (rhs.value_ == 0) panic("ERR_SHEKEL_DIVISION_BY_ZERO: Modulo by zero");
        return Shekel(value_ % rhs.value_);
    }

    Shekel& operator+=(const Shekel& rhs) {
        *this = *this + rhs;
        return *this;
    }
    Shekel& operator-=(const Shekel& rhs) {
        *this = *this - rhs;
        return *this;
    }
    Shekel& operator*=(const Shekel& rhs) {
        *this = *this * rhs;
        return *this;
    }
    Shekel& operator/=(const Shekel& rhs) {
        *this = *this / rhs;
        return *this;
    }

    TriBool operator==(const Shekel& rhs) const { return TriBool::from_bool(value_ == rhs.value_); }
    TriBool operator!=(const Shekel& rhs) const { return TriBool::from_bool(value_ != rhs.value_); }
    TriBool operator<(const Shekel& rhs) const { return TriBool::from_bool(value_ < rhs.value_); }
    TriBool operator<=(const Shekel& rhs) const { return TriBool::from_bool(value_ <= rhs.value_); }
    TriBool operator>(const Shekel& rhs) const { return TriBool::from_bool(value_ > rhs.value_); }
    TriBool operator>=(const Shekel& rhs) const { return TriBool::from_bool(value_ >= rhs.value_); }

    friend std::ostream& operator<<(std::ostream& os, const Shekel& s) {
        return os << s.value_ << " AGR";
    }

private:
    uint64_t value_;

    [[noreturn]] static void panic(const char* reason) {
        std::cerr << "\n" << reason << "\n" << std::flush;
        std::abort();
    }
};

inline Shekel to_shekel(int64_t v) {
    return Shekel::from_signed(v);
}

inline int64_t from_shekel(const Shekel& s) {
    return s.to_signed();
}

// ============================================================================
// Tea-Bag Object Pool Engine (MAX_REUSE_CYCLES = 5, Zero-Scrubbing on Release)
// ============================================================================

inline constexpr int64_t kMaxReuseCycles = 5;

struct TeaBagStats {
    std::atomic<int64_t> os_allocs{0};
    std::atomic<int64_t> pool_reuses{0};
    std::atomic<int64_t> zero_scrubs{0};
    std::atomic<int64_t> os_retirements{0};
};

inline TeaBagStats& tea_bag_stats() {
    static TeaBagStats s;
    return s;
}

inline void secure_zero_memory(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

inline size_t pool_size_class(int64_t requested) {
    size_t min_cap = 16;
    size_t req = requested > 0 ? static_cast<size_t>(requested) : 0;
    size_t cap = std::max(min_cap, req);
    size_t pow2 = min_cap;
    while (pow2 < cap && pow2 <= (size_t(1) << 28)) {
        pow2 <<= 1;
    }
    return pow2 < cap ? cap : pow2;
}

template <typename T>
class TeaBagBoxPool {
public:
    struct Slot {
        void* raw = nullptr;
        int64_t reuse_cycles = 0;
    };

    static TeaBagBoxPool& instance() {
        static TeaBagBoxPool p;
        return p;
    }

    ~TeaBagBoxPool() {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& s : free_slots_) {
            ::operator delete(s.raw);
        }
        free_slots_.clear();
    }

    T* acquire_fresh(T val, int64_t& out_cycles) {
        void* mem = ::operator new(sizeof(T));
        out_cycles = 0;
        tea_bag_stats().os_allocs.fetch_add(1, std::memory_order_relaxed);
        return new (mem) T(std::move(val));
    }

    T* acquire_reuse(T val, int64_t& out_cycles) {
        Slot slot{};
        bool found = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!free_slots_.empty()) {
                slot = free_slots_.back();
                free_slots_.pop_back();
                found = true;
            }
        }
        if (found) {
            out_cycles = slot.reuse_cycles;
            tea_bag_stats().pool_reuses.fetch_add(1, std::memory_order_relaxed);
            return new (slot.raw) T(std::move(val));
        }
        return acquire_fresh(std::move(val), out_cycles);
    }

    void release(T* ptr, int64_t current_cycles) {
        if (!ptr) return;
        ptr->~T();
        secure_zero_memory(ptr, sizeof(T));
        tea_bag_stats().zero_scrubs.fetch_add(1, std::memory_order_relaxed);
        int64_t next_cycles = current_cycles + 1;
        if (next_cycles < kMaxReuseCycles) {
            std::lock_guard<std::mutex> lk(mu_);
            free_slots_.push_back(Slot{static_cast<void*>(ptr), next_cycles});
        } else {
            ::operator delete(ptr);
            tea_bag_stats().os_retirements.fetch_add(1, std::memory_order_relaxed);
        }
    }

private:
    std::mutex mu_;
    std::vector<Slot> free_slots_;
};

template <typename T>
class KosherBox {
public:
    KosherBox() = default;

    static KosherBox alloc_fresh(T initial) {
        int64_t cyc = 0;
        T* p = TeaBagBoxPool<T>::instance().acquire_fresh(std::move(initial), cyc);
        return KosherBox(p, cyc, true);
    }

    static KosherBox alloc_reuse(T initial) {
        int64_t cyc = 0;
        T* p = TeaBagBoxPool<T>::instance().acquire_reuse(std::move(initial), cyc);
        return KosherBox(p, cyc, true);
    }

    explicit KosherBox(T initial) {
        *this = alloc_fresh(std::move(initial));
    }

    ~KosherBox() {
        if (alive_ && ptr_) {
            TeaBagBoxPool<T>::instance().release(ptr_, reuse_cycles_);
            ptr_ = nullptr;
            alive_ = false;
        }
    }

    KosherBox(KosherBox&& other) noexcept
        : ptr_(other.ptr_), reuse_cycles_(other.reuse_cycles_), alive_(other.alive_) {
        other.ptr_ = nullptr;
        other.alive_ = false;
        other.reuse_cycles_ = 0;
    }

    KosherBox& operator=(KosherBox&& other) noexcept {
        if (this != &other) {
            if (alive_ && ptr_) {
                TeaBagBoxPool<T>::instance().release(ptr_, reuse_cycles_);
            }
            ptr_ = other.ptr_;
            reuse_cycles_ = other.reuse_cycles_;
            alive_ = other.alive_;
            other.ptr_ = nullptr;
            other.alive_ = false;
            other.reuse_cycles_ = 0;
        }
        return *this;
    }

    KosherBox(const KosherBox&) = delete;
    KosherBox& operator=(const KosherBox&) = delete;

    const T& get() const {
        ensure_alive("read");
        return *ptr_;
    }

    void set(T val) {
        assert_not_shabbat("KosherBox::set");
        ensure_alive("write");
        *ptr_ = std::move(val);
    }

    T* raw_ptr() const {
        ensure_alive("raw_ptr");
        return ptr_;
    }

    bool is_alive() const { return alive_; }
    int64_t reuse_cycles() const { return reuse_cycles_; }

    void clean() {
        if (!alive_ || !ptr_) {
            std::cerr << "\nERR_KASHRUT_VIOLATION: לנקות invoked on uninitialized or already-released KosherBox.\n"
                      << std::flush;
            std::abort();
        }
        T* p = ptr_;
        int64_t cyc = reuse_cycles_;
        ptr_ = nullptr;
        alive_ = false;
        TeaBagBoxPool<T>::instance().release(p, cyc);
    }

private:
    KosherBox(T* p, int64_t cyc, bool alive)
        : ptr_(p), reuse_cycles_(cyc), alive_(alive) {}

    T* ptr_ = nullptr;
    int64_t reuse_cycles_ = 0;
    bool alive_ = false;

    void ensure_alive(const char* op) const {
        if (!alive_ || !ptr_) {
            std::cerr << "\nERR_KASHRUT_VIOLATION: Attempted " << op
                      << " on uninitialized or released KosherBox.\n"
                      << std::flush;
            std::abort();
        }
    }
};

template <typename T>
class TeaBagBufferPool {
public:
    struct Slab {
        void* raw = nullptr;
        size_t cap = 0;
        int64_t reuse_cycles = 0;
    };

    static TeaBagBufferPool& instance() {
        static TeaBagBufferPool p;
        return p;
    }

    ~TeaBagBufferPool() {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& kv : free_slabs_) {
            for (const auto& s : kv.second) {
                ::operator delete(s.raw);
            }
        }
        free_slabs_.clear();
    }

    void acquire_fresh(size_t count, T*& out_ptr, size_t& out_cap, int64_t& out_cycles) {
        size_t cap = pool_size_class(static_cast<int64_t>(count));
        void* mem = ::operator new(cap * sizeof(T));
        out_ptr = static_cast<T*>(mem);
        std::uninitialized_value_construct_n(out_ptr, count);
        out_cap = cap;
        out_cycles = 0;
        tea_bag_stats().os_allocs.fetch_add(1, std::memory_order_relaxed);
    }

    void acquire_reuse(size_t count, T*& out_ptr, size_t& out_cap, int64_t& out_cycles) {
        size_t cap = pool_size_class(static_cast<int64_t>(count));
        Slab slab{};
        bool found = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = free_slabs_.find(cap);
            if (it != free_slabs_.end() && !it->second.empty()) {
                slab = it->second.back();
                it->second.pop_back();
                found = true;
            }
        }
        if (found) {
            out_ptr = static_cast<T*>(slab.raw);
            std::uninitialized_value_construct_n(out_ptr, count);
            out_cap = slab.cap;
            out_cycles = slab.reuse_cycles;
            tea_bag_stats().pool_reuses.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        acquire_fresh(count, out_ptr, out_cap, out_cycles);
    }

    void release(T* ptr, size_t count, size_t cap, int64_t current_cycles) {
        if (!ptr) return;
        std::destroy_n(ptr, count);
        secure_zero_memory(ptr, cap * sizeof(T));
        tea_bag_stats().zero_scrubs.fetch_add(1, std::memory_order_relaxed);
        int64_t next_cycles = current_cycles + 1;
        if (next_cycles < kMaxReuseCycles) {
            std::lock_guard<std::mutex> lk(mu_);
            free_slabs_[cap].push_back(Slab{static_cast<void*>(ptr), cap, next_cycles});
        } else {
            ::operator delete(ptr);
            tea_bag_stats().os_retirements.fetch_add(1, std::memory_order_relaxed);
        }
    }

private:
    std::mutex mu_;
    std::unordered_map<size_t, std::vector<Slab>> free_slabs_;
};

template <typename T>
class KosherBuffer {
public:
    KosherBuffer() = default;

    static KosherBuffer alloc_fresh(int64_t count) {
        validate_count(count);
        KosherBuffer buf;
        buf.count_ = static_cast<size_t>(count);
        TeaBagBufferPool<T>::instance().acquire_fresh(buf.count_, buf.ptr_, buf.cap_, buf.reuse_cycles_);
        buf.alive_ = true;
        return buf;
    }

    static KosherBuffer alloc_reuse(int64_t count) {
        validate_count(count);
        KosherBuffer buf;
        buf.count_ = static_cast<size_t>(count);
        TeaBagBufferPool<T>::instance().acquire_reuse(buf.count_, buf.ptr_, buf.cap_, buf.reuse_cycles_);
        buf.alive_ = true;
        return buf;
    }

    explicit KosherBuffer(int64_t count) {
        *this = alloc_fresh(count);
    }

    ~KosherBuffer() {
        if (alive_ && ptr_) {
            TeaBagBufferPool<T>::instance().release(ptr_, count_, cap_, reuse_cycles_);
            ptr_ = nullptr;
            count_ = 0;
            cap_ = 0;
            alive_ = false;
        }
    }

    KosherBuffer(KosherBuffer&& other) noexcept
        : ptr_(other.ptr_),
          count_(other.count_),
          cap_(other.cap_),
          reuse_cycles_(other.reuse_cycles_),
          alive_(other.alive_) {
        other.ptr_ = nullptr;
        other.count_ = 0;
        other.cap_ = 0;
        other.reuse_cycles_ = 0;
        other.alive_ = false;
    }

    KosherBuffer& operator=(KosherBuffer&& other) noexcept {
        if (this != &other) {
            if (alive_ && ptr_) {
                TeaBagBufferPool<T>::instance().release(ptr_, count_, cap_, reuse_cycles_);
            }
            ptr_ = other.ptr_;
            count_ = other.count_;
            cap_ = other.cap_;
            reuse_cycles_ = other.reuse_cycles_;
            alive_ = other.alive_;
            other.ptr_ = nullptr;
            other.count_ = 0;
            other.cap_ = 0;
            other.reuse_cycles_ = 0;
            other.alive_ = false;
        }
        return *this;
    }

    KosherBuffer(const KosherBuffer&) = delete;
    KosherBuffer& operator=(const KosherBuffer&) = delete;

    const T& at(int64_t idx) const {
        ensure_bounds(idx, "read");
        return ptr_[static_cast<size_t>(idx)];
    }

    void set(int64_t idx, T val) {
        assert_not_shabbat("KosherBuffer::set");
        ensure_bounds(idx, "write");
        ptr_[static_cast<size_t>(idx)] = std::move(val);
    }

    int64_t size() const {
        ensure_alive("size");
        return static_cast<int64_t>(count_);
    }

    int64_t capacity() const {
        ensure_alive("capacity");
        return static_cast<int64_t>(cap_);
    }

    int64_t reuse_cycles() const { return reuse_cycles_; }

    int64_t tzedakah_release() {
        assert_not_shabbat("KosherBuffer::tzedakah_release");
        ensure_alive("tzedakah_release");
        size_t release = std::max<size_t>(1, cap_ / 10);
        if (release >= cap_) return 0;
        size_t new_cap = cap_ - release;
        size_t new_count = std::min(count_, new_cap);
        void* new_mem = ::operator new(new_cap * sizeof(T));
        T* new_ptr = static_cast<T*>(new_mem);
        for (size_t i = 0; i < new_count; ++i) {
            new (new_ptr + i) T(std::move(ptr_[i]));
        }
        std::destroy_n(ptr_, count_);
        secure_zero_memory(ptr_, cap_ * sizeof(T));
        ::operator delete(ptr_);
        ptr_ = new_ptr;
        count_ = new_count;
        cap_ = new_cap;
        return static_cast<int64_t>(release);
    }

    bool is_alive() const { return alive_; }

    void clean() {
        if (!alive_ || !ptr_) {
            std::cerr << "\nERR_KASHRUT_VIOLATION: לנקות invoked on uninitialized or already-released KosherBuffer.\n"
                      << std::flush;
            std::abort();
        }
        T* p = ptr_;
        size_t cnt = count_;
        size_t cp = cap_;
        int64_t cyc = reuse_cycles_;
        ptr_ = nullptr;
        count_ = 0;
        cap_ = 0;
        alive_ = false;
        TeaBagBufferPool<T>::instance().release(p, cnt, cp, cyc);
    }

private:
    static void validate_count(int64_t count) {
        if (count < 0) {
            std::cerr << "\nERR_ALLOCATION_INVALID_SIZE: Negative buffer count (" << count << ").\n"
                      << std::flush;
            std::abort();
        }
    }

    T* ptr_ = nullptr;
    size_t count_ = 0;
    size_t cap_ = 0;
    int64_t reuse_cycles_ = 0;
    bool alive_ = false;

    void ensure_alive(const char* op) const {
        if (!alive_ || !ptr_) {
            std::cerr << "\nERR_KASHRUT_VIOLATION: Attempted " << op
                      << " on uninitialized or released KosherBuffer.\n"
                      << std::flush;
            std::abort();
        }
    }

    void ensure_bounds(int64_t idx, const char* op) const {
        ensure_alive(op);
        if (idx < 0 || static_cast<size_t>(idx) >= count_) {
            std::cerr << "\nERR_BOUNDS_VIOLATION: Index " << idx
                      << " out of bounds for KosherBuffer of length " << count_ << ".\n"
                      << std::flush;
            std::abort();
        }
    }
};

inline std::vector<int64_t> tea_bag_pool_stats() {
    auto& s = tea_bag_stats();
    return {
        s.os_allocs.load(std::memory_order_relaxed),
        s.pool_reuses.load(std::memory_order_relaxed),
        s.zero_scrubs.load(std::memory_order_relaxed),
        s.os_retirements.load(std::memory_order_relaxed)
    };
}

// ============================================================================
// Unmanaged Foreign Pointer Abstraction (טרף_מצביע<T>)
// ============================================================================

template <typename T>
class TreifPtr {
public:
    TreifPtr() = default;
    static TreifPtr from_address(T* p) {
        TreifPtr tp;
        tp.ptr_ = p;
        return tp;
    }
    static TreifPtr from_int(int64_t raw_addr) {
        TreifPtr tp;
        tp.ptr_ = reinterpret_cast<T*>(static_cast<uintptr_t>(raw_addr));
        return tp;
    }

    T deref() const {
        if (!ptr_) {
            std::cerr << "\nERR_NULL_POINTER_DEREF: Dereferenced null טרף_מצביע.\n" << std::flush;
            std::abort();
        }
        return *ptr_;
    }

    void set(T val) {
        assert_not_shabbat("TreifPtr::set");
        if (!ptr_) {
            std::cerr << "\nERR_NULL_POINTER_DEREF: Assigned through null טרף_מצביע.\n" << std::flush;
            std::abort();
        }
        *ptr_ = std::move(val);
    }

    T* raw() const { return ptr_; }

private:
    T* ptr_ = nullptr;
};

// ============================================================================
// Maaser Ledger Accumulator & Tzedakah Intrinsic (צדקה)
// ============================================================================

inline std::atomic<int64_t> g_tzedakah_box{0};

inline int64_t tzedakah(int64_t& amount) {
    assert_not_shabbat("tzedakah(int64_t&)");
    const int64_t maaser = (amount > 0) ? (amount / 10) : 0;
    amount -= maaser;
    g_tzedakah_box.fetch_add(maaser, std::memory_order_relaxed);
    return maaser;
}

inline int64_t tzedakah(const int64_t& amount) {
    const int64_t maaser = (amount > 0) ? (amount / 10) : 0;
    g_tzedakah_box.fetch_add(maaser, std::memory_order_relaxed);
    return maaser;
}

inline Shekel tzedakah(Shekel& amount) {
    assert_not_shabbat("tzedakah(Shekel&)");
    const uint64_t maaser = amount.raw() / 10ULL;
    amount -= Shekel(maaser);
    g_tzedakah_box.fetch_add(static_cast<int64_t>(maaser), std::memory_order_relaxed);
    return Shekel(maaser);
}

inline Shekel tzedakah(const Shekel& amount) {
    const uint64_t maaser = amount.raw() / 10ULL;
    g_tzedakah_box.fetch_add(static_cast<int64_t>(maaser), std::memory_order_relaxed);
    return Shekel(maaser);
}

template <typename T>
inline int64_t tzedakah(KosherBuffer<T>& buf) {
    return buf.tzedakah_release();
}

// ============================================================================
// Console Output (הדפס)
// ============================================================================

template <typename T>
struct is_std_vector : std::false_type {};
template <typename T>
struct is_std_vector<std::vector<T>> : std::true_type {};

template <typename T>
struct is_std_unordered_map : std::false_type {};
template <typename K, typename V, typename H, typename E, typename A>
struct is_std_unordered_map<std::unordered_map<K, V, H, E, A>> : std::true_type {};

template <typename T>
inline void write_val(std::ostream& os, const T& v) {
    if constexpr (std::is_same_v<std::decay_t<T>, std::vector<uint8_t>>) {
        os << "bytes[" << v.size() << "]";
    } else if constexpr (is_std_vector<std::decay_t<T>>::value) {
        os << '[';
        for (size_t i = 0; i < v.size(); ++i) {
            if (i > 0) os << ", ";
            write_val(os, v[i]);
        }
        os << ']';
    } else if constexpr (is_std_unordered_map<std::decay_t<T>>::value) {
        os << '{';
        bool first = true;
        for (const auto& kv : v) {
            if (!first) os << ", ";
            first = false;
            write_val(os, kv.first);
            os << ": ";
            write_val(os, kv.second);
        }
        os << '}';
    } else {
        os << v;
    }
}

inline std::mutex& print_mutex() {
    static std::mutex m;
    return m;
}

inline void print() {
    std::lock_guard<std::mutex> lk(print_mutex());
    std::cout << '\n' << std::flush;
}

template <typename First, typename... Rest>
inline void print(const First& first, const Rest&... rest) {
    std::lock_guard<std::mutex> lk(print_mutex());
    write_val(std::cout, first);
    ((std::cout << ' ', write_val(std::cout, rest)), ...);
    std::cout << '\n' << std::flush;
}

// ============================================================================
// CLI Arguments, Input, Lengths & Formatting
// ============================================================================

inline std::vector<std::string> g_cli_args;

inline void init_args(int argc, char** argv) {
    g_cli_args.clear();
    for (int i = 0; i < argc; ++i) {
        if (argv[i] != nullptr) {
            g_cli_args.emplace_back(argv[i]);
        }
    }
}

inline std::vector<std::string> args() {
    return g_cli_args;
}

inline std::string read_line() {
    std::string line;
    if (!std::getline(std::cin, line)) {
        return std::string();
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    if (line.size() >= 3 &&
        static_cast<unsigned char>(line[0]) == 0xEF &&
        static_cast<unsigned char>(line[1]) == 0xBB &&
        static_cast<unsigned char>(line[2]) == 0xBF) {
        line.erase(0, 3);
    }
    return line;
}

inline int64_t read_int() {
    std::string line = read_line();
    try {
        size_t idx = 0;
        long long val = std::stoll(line, &idx, 10);
        while (idx < line.size() && (line[idx] == ' ' || line[idx] == '\t')) {
            ++idx;
        }
        if (idx != line.size()) {
            std::cerr << "\nERR_INPUT_PARSE: Expected signed integer, got '" << line << "'.\n"
                      << std::flush;
            std::abort();
        }
        return static_cast<int64_t>(val);
    } catch (...) {
        std::cerr << "\nERR_INPUT_PARSE: Expected signed integer, got '" << line << "'.\n"
                  << std::flush;
        std::abort();
    }
}

inline int64_t len(const std::string& s) {
    int64_t count = 0;
    for (unsigned char c : s) {
        if ((c & 0xC0u) != 0x80u) {
            ++count;
        }
    }
    return count;
}

template <typename T>
inline int64_t len(const KosherBuffer<T>& buf) {
    return buf.size();
}

template <typename T>
inline int64_t len(const std::vector<T>& v) {
    return static_cast<int64_t>(v.size());
}

inline std::string to_str(int64_t v) {
    return std::to_string(v);
}

inline std::string to_str(double v) {
    std::ostringstream oss;
    oss << v;
    return oss.str();
}

inline std::string to_str(const Shekel& s) {
    std::ostringstream oss;
    oss << s;
    return oss.str();
}

inline std::string to_str(const TriBool& tb) {
    std::ostringstream oss;
    oss << tb;
    return oss.str();
}

inline std::string to_str(const std::string& s) {
    return s;
}

// ============================================================================
// Lists & Hash Maps (רשימה<T>, מפה<K, V>)
// ============================================================================

template <typename T>
inline void list_push(std::vector<T>& vec, T item) {
    assert_not_shabbat("list_push");
    vec.push_back(std::move(item));
}

template <typename T>
inline T list_pop(std::vector<T>& vec) {
    assert_not_shabbat("list_pop");
    if (vec.empty()) {
        std::cerr << "\nERR_BOUNDS_VIOLATION: Attempted pop on empty list.\n" << std::flush;
        std::abort();
    }
    T val = std::move(vec.back());
    vec.pop_back();
    return val;
}

template <typename T>
inline const T& list_at(const std::vector<T>& vec, int64_t idx) {
    if (idx < 0 || static_cast<size_t>(idx) >= vec.size()) {
        std::cerr << "\nERR_BOUNDS_VIOLATION: List index " << idx
                  << " out of bounds (length " << vec.size() << ").\n" << std::flush;
        std::abort();
    }
    return vec[static_cast<size_t>(idx)];
}

template <typename T>
inline void list_set(std::vector<T>& vec, int64_t idx, T val) {
    assert_not_shabbat("list_set");
    if (idx < 0 || static_cast<size_t>(idx) >= vec.size()) {
        std::cerr << "\nERR_BOUNDS_VIOLATION: List index " << idx
                  << " out of bounds (length " << vec.size() << ").\n" << std::flush;
        std::abort();
    }
    vec[static_cast<size_t>(idx)] = std::move(val);
}

template <typename K>
struct KeyHash {
    size_t operator()(const K& k) const { return std::hash<K>{}(k); }
};

template <>
struct KeyHash<Shekel> {
    size_t operator()(const Shekel& s) const { return std::hash<uint64_t>{}(s.raw()); }
};

template <>
struct KeyHash<TriBool> {
    size_t operator()(const TriBool& tb) const {
        return std::hash<uint8_t>{}(static_cast<uint8_t>(tb.state()));
    }
};

template <typename K>
struct KeyEq {
    bool operator()(const K& a, const K& b) const { return a == b; }
};

template <>
struct KeyEq<Shekel> {
    bool operator()(const Shekel& a, const Shekel& b) const { return a.raw() == b.raw(); }
};

template <>
struct KeyEq<TriBool> {
    bool operator()(const TriBool& a, const TriBool& b) const {
        return a.state() == b.state();
    }
};

template <typename K, typename V>
using Map = std::unordered_map<K, V, KeyHash<K>, KeyEq<K>>;

template <typename K, typename V>
inline int64_t len(const Map<K, V>& m) {
    return static_cast<int64_t>(m.size());
}

template <typename K, typename V>
inline V map_get(const Map<K, V>& m, const K& k) {
    auto it = m.find(k);
    if (it == m.end()) {
        std::cerr << "\nERR_KEY_NOT_FOUND: Requested key absent from map container.\n" << std::flush;
        std::abort();
    }
    return it->second;
}

template <typename K, typename V>
inline void map_set(Map<K, V>& m, const K& k, V val) {
    assert_not_shabbat("map_set");
    m[k] = std::move(val);
}

template <typename K, typename V>
inline TriBool map_contains(const Map<K, V>& m, const K& k) {
    return TriBool::from_bool(m.find(k) != m.end());
}

// ============================================================================
// Sum-Type Result<T, E> (תוצאה<T, E>) & Basic File I/O
// ============================================================================

template <typename T, typename E>
class Result {
    struct OkWrap { T val; };
    struct ErrWrap { E err; };
    std::variant<OkWrap, ErrWrap> storage_;

    explicit Result(OkWrap w) : storage_(std::move(w)) {}
    explicit Result(ErrWrap w) : storage_(std::move(w)) {}

public:
    static Result ok(T v) { return Result(OkWrap{std::move(v)}); }
    static Result err(E e) { return Result(ErrWrap{std::move(e)}); }

    bool is_ok() const { return storage_.index() == 0; }
    const T& unwrap_ok() const { return std::get<0>(storage_).val; }
    const E& unwrap_err() const { return std::get<1>(storage_).err; }

    friend std::ostream& operator<<(std::ostream& os, const Result& r) {
        if (r.is_ok()) {
            os << "OK(";
            write_val(os, r.unwrap_ok());
            return os << ')';
        } else {
            os << "ERR(";
            write_val(os, r.unwrap_err());
            return os << ')';
        }
    }
};

inline Result<std::string, std::string> read_file(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        return Result<std::string, std::string>::err("ERR_IO_OPEN_FAILED: " + path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return Result<std::string, std::string>::ok(oss.str());
}

inline Result<int64_t, std::string> write_file(const std::string& path, const std::string& content) {
    assert_not_shabbat("write_file");
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        return Result<int64_t, std::string>::err("ERR_IO_OPEN_FAILED: " + path);
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!ofs) {
        return Result<int64_t, std::string>::err("ERR_IO_WRITE_FAILED: " + path);
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(content.size()));
}

// ============================================================================
// Runtime Preconditions (נדר) & Structured Concurrency (מניין)
// ============================================================================

inline void assert_neder(
    const TriBool& cond,
    const char* expr_desc,
    const char* custom_msg,
    int line
) {
    if (!cond.to_bool_existential("contract")) {
        std::cerr << "\nERR_CONTRACT_VIOLATION: Assertion failed at line " << line << ": ";
        if (custom_msg != nullptr && custom_msg[0] != '\0') {
            std::cerr << custom_msg;
        } else {
            std::cerr << expr_desc;
        }
        std::cerr << "\n" << std::flush;
        std::abort();
    }
}

class MinyanScope {
public:
    MinyanScope() = default;
    MinyanScope(const MinyanScope&) = delete;
    MinyanScope& operator=(const MinyanScope&) = delete;

    template <typename Fn>
    void spawn(Fn&& fn) {
        threads_.emplace_back(std::forward<Fn>(fn));
    }

    ~MinyanScope() {
        for (auto& t : threads_) {
            if (t.joinable()) {
                t.join();
            }
        }
    }

private:
    std::vector<std::thread> threads_;
};

// ============================================================================
// Cryptographic Primitives, Binary Codec, TCP P2P, Time & Host Telemetry
// ============================================================================

namespace detail_sys {

inline uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

inline uint64_t rotr64(uint64_t x, int n) {
    return (x >> n) | (x << (64 - n));
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

inline uint32_t load_be32_u8(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void store_be32_u8(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

inline uint64_t load_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

inline void store_be64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
}

inline std::string to_hex_lower(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = kHex[(data[i] >> 4) & 0xF];
        out[2 * i + 1] = kHex[data[i] & 0xF];
    }
    return out;
}

inline int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool from_hex_exact(const std::string& hex, std::vector<uint8_t>& out, size_t expected_bytes = 0) {
    if (hex.size() % 2 != 0) return false;
    if (expected_bytes != 0 && hex.size() != expected_bytes * 2) return false;
    out.resize(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// --- FIPS 180-4 SHA-256 ---
inline constexpr std::array<uint32_t, 64> SHA256_K = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

inline std::array<uint8_t, 32> sha256_bytes_raw(const uint8_t* data, size_t len) {
    std::array<uint32_t, 8> h = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    std::vector<uint8_t> buf(data, data + len);
    buf.push_back(0x80);
    while ((buf.size() % 64) != 56) {
        buf.push_back(0);
    }
    uint64_t bit_len = static_cast<uint64_t>(len) << 3;
    for (int i = 7; i >= 0; --i) {
        buf.push_back(static_cast<uint8_t>((bit_len >> (8 * i)) & 0xFF));
    }
    for (size_t off = 0; off < buf.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = load_be32_u8(buf.data() + off + 4 * i);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + SHA256_K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        store_be32_u8(out.data() + 4 * i, h[i]);
    }
    return out;
}

// --- BLAKE3 ---
inline constexpr std::array<uint32_t, 8> B3_IV = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

inline constexpr std::array<uint8_t, 16> B3_PERM = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

enum : uint32_t {
    B3_CHUNK_START = 1U << 0,
    B3_CHUNK_END = 1U << 1,
    B3_PARENT = 1U << 2,
    B3_ROOT = 1U << 3
};

inline void b3_g(std::array<uint32_t, 16>& st, int a, int b, int c, int d, uint32_t mx, uint32_t my) {
    st[a] = st[a] + st[b] + mx;
    st[d] = rotr32(st[d] ^ st[a], 16);
    st[c] = st[c] + st[d];
    st[b] = rotr32(st[b] ^ st[c], 12);
    st[a] = st[a] + st[b] + my;
    st[d] = rotr32(st[d] ^ st[a], 8);
    st[c] = st[c] + st[d];
    st[b] = rotr32(st[b] ^ st[c], 7);
}

inline void b3_round(std::array<uint32_t, 16>& st, const std::array<uint32_t, 16>& m) {
    b3_g(st, 0, 4, 8, 12, m[0], m[1]);
    b3_g(st, 1, 5, 9, 13, m[2], m[3]);
    b3_g(st, 2, 6, 10, 14, m[4], m[5]);
    b3_g(st, 3, 7, 11, 15, m[6], m[7]);
    b3_g(st, 0, 5, 10, 15, m[8], m[9]);
    b3_g(st, 1, 6, 11, 12, m[10], m[11]);
    b3_g(st, 2, 7, 8, 13, m[12], m[13]);
    b3_g(st, 3, 4, 9, 14, m[14], m[15]);
}

inline std::array<uint32_t, 16> b3_compress(
    const std::array<uint32_t, 8>& cv,
    const uint8_t block[64],
    uint32_t block_len,
    uint64_t counter,
    uint32_t flags
) {
    std::array<uint32_t, 16> m{};
    for (int i = 0; i < 16; ++i) m[i] = load_le32(block + 4 * i);
    std::array<uint32_t, 16> st = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        static_cast<uint32_t>(counter),
        static_cast<uint32_t>(counter >> 32),
        block_len,
        flags
    };
    for (int r = 0; r < 7; ++r) {
        b3_round(st, m);
        if (r < 6) {
            std::array<uint32_t, 16> perm{};
            for (int i = 0; i < 16; ++i) perm[i] = m[B3_PERM[i]];
            m = perm;
        }
    }
    for (int i = 0; i < 8; ++i) {
        st[i] ^= st[i + 8];
        st[i + 8] ^= cv[i];
    }
    return st;
}

struct B3Output {
    std::array<uint32_t, 8> input_cv{};
    std::array<uint8_t, 64> block{};
    uint32_t block_len = 0;
    uint64_t counter = 0;
    uint32_t flags = 0;

    std::array<uint32_t, 8> chaining_value() const {
        auto out = b3_compress(input_cv, block.data(), block_len, counter, flags);
        std::array<uint32_t, 8> cv{};
        for (int i = 0; i < 8; ++i) cv[i] = out[i];
        return cv;
    }

    std::array<uint8_t, 32> root_hash() const {
        auto out = b3_compress(input_cv, block.data(), block_len, 0, flags | B3_ROOT);
        std::array<uint8_t, 32> digest{};
        for (int i = 0; i < 8; ++i) store_le32(digest.data() + 4 * i, out[i]);
        return digest;
    }
};

inline B3Output b3_parent_output(
    const std::array<uint32_t, 8>& left_cv,
    const std::array<uint32_t, 8>& right_cv
) {
    B3Output out;
    out.input_cv = B3_IV;
    for (int i = 0; i < 8; ++i) {
        store_le32(out.block.data() + 4 * i, left_cv[i]);
        store_le32(out.block.data() + 32 + 4 * i, right_cv[i]);
    }
    out.block_len = 64;
    out.counter = 0;
    out.flags = B3_PARENT;
    return out;
}

inline B3Output b3_chunk_output(const uint8_t* data, size_t len, uint64_t chunk_index) {
    std::array<uint32_t, 8> cv = B3_IV;
    if (len == 0) {
        B3Output out;
        out.input_cv = cv;
        out.block.fill(0);
        out.block_len = 0;
        out.counter = chunk_index;
        out.flags = B3_CHUNK_START | B3_CHUNK_END;
        return out;
    }
    size_t pos = 0;
    while (pos < len) {
        size_t take = std::min<size_t>(64, len - pos);
        bool is_first = (pos == 0);
        bool is_last = (pos + take == len);
        std::array<uint8_t, 64> blk{};
        std::memcpy(blk.data(), data + pos, take);
        uint32_t flags = (is_first ? B3_CHUNK_START : 0U) | (is_last ? B3_CHUNK_END : 0U);
        if (is_last) {
            B3Output out;
            out.input_cv = cv;
            out.block = blk;
            out.block_len = static_cast<uint32_t>(take);
            out.counter = chunk_index;
            out.flags = flags;
            return out;
        }
        auto comp = b3_compress(cv, blk.data(), static_cast<uint32_t>(take), chunk_index, flags);
        for (int i = 0; i < 8; ++i) cv[i] = comp[i];
        pos += take;
    }
    return B3Output{};
}

inline std::array<uint8_t, 32> blake3_bytes_raw(const uint8_t* data, size_t len) {
    if (len <= 1024) {
        return b3_chunk_output(data, len, 0).root_hash();
    }
    std::vector<std::array<uint32_t, 8>> cv_stack;
    size_t pos = 0;
    uint64_t chunk_idx = 0;
    while (pos + 1024 < len) {
        auto cv = b3_chunk_output(data + pos, 1024, chunk_idx).chaining_value();
        uint64_t total_chunks = chunk_idx + 1;
        while ((total_chunks & 1ULL) == 0ULL) {
            auto left = cv_stack.back();
            cv_stack.pop_back();
            cv = b3_parent_output(left, cv).chaining_value();
            total_chunks >>= 1;
        }
        cv_stack.push_back(cv);
        pos += 1024;
        chunk_idx += 1;
    }
    B3Output out = b3_chunk_output(data + pos, len - pos, chunk_idx);
    while (!cv_stack.empty()) {
        auto left = cv_stack.back();
        cv_stack.pop_back();
        out = b3_parent_output(left, out.chaining_value());
    }
    return out.root_hash();
}

// --- FIPS 180-4 SHA-512 ---
inline constexpr std::array<uint64_t, 80> SHA512_K = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

inline std::array<uint8_t, 64> sha512_bytes(const uint8_t* data, size_t len) {
    std::array<uint64_t, 8> h = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    std::vector<uint8_t> buf(data, data + len);
    buf.push_back(0x80);
    while ((buf.size() % 128) != 112) buf.push_back(0);
    uint64_t bit_len_lo = static_cast<uint64_t>(len) << 3;
    uint64_t bit_len_hi = static_cast<uint64_t>(len) >> 61;
    for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>(bit_len_hi >> (56 - 8 * i)));
    for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>(bit_len_lo >> (56 - 8 * i)));
    for (size_t off = 0; off < buf.size(); off += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = load_be64(buf.data() + off + 8 * i);
        for (int i = 16; i < 80; ++i) {
            uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i) {
            uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            uint64_t ch = (e & f) ^ ((~e) & g);
            uint64_t temp1 = hh + S1 + ch + SHA512_K[i] + w[i];
            uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint64_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::array<uint8_t, 64> out{};
    for (int i = 0; i < 8; ++i) store_be64(out.data() + 8 * i, h[i]);
    return out;
}

// --- RFC 8032 Ed25519 ---
using gf = int64_t[16];
inline constexpr gf GF0 = {0};
inline constexpr gf GF1 = {1};
inline constexpr gf ED_D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
inline constexpr gf ED_D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
inline constexpr gf ED_X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
inline constexpr gf ED_Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
inline constexpr gf ED_I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

inline constexpr uint8_t ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

inline void gf_set(gf r, const gf a) { for (int i = 0; i < 16; ++i) r[i] = a[i]; }
inline void gf_add(gf o, const gf a, const gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i]; }
inline void gf_sub(gf o, const gf a, const gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i]; }

inline void car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

inline void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31]{};
    for (int i = 0; i < 16; ++i)
        for (int j = 0; j < 16; ++j)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

inline void gf_sqr(gf o, const gf a) { gf_mul(o, a, a); }

inline void sel25519(gf p, gf q, int b) {
    int64_t c = ~(static_cast<int64_t>(b) - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

inline void pack25519(uint8_t* o, const gf n) {
    gf m, t;
    gf_set(t, n);
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>(t[i] >> 8);
    }
}

inline void unpack25519(gf o, const uint8_t* n) {
    for (int i = 0; i < 16; ++i)
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    o[15] &= 0x7fff;
}

inline int neq25519(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    uint32_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (c[i] ^ d[i]);
    return diff != 0 ? 1 : 0;
}

inline uint8_t par25519(const gf a) {
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

inline void inv25519(gf o, const gf i) {
    gf c;
    gf_set(c, i);
    for (int a = 253; a >= 0; --a) {
        gf_sqr(c, c);
        if (a != 2 && a != 4) gf_mul(c, c, i);
    }
    gf_set(o, c);
}

inline void pow2523(gf o, const gf i) {
    gf c;
    gf_set(c, i);
    for (int a = 250; a >= 0; --a) {
        gf_sqr(c, c);
        if (a != 1) gf_mul(c, c, i);
    }
    gf_set(o, c);
}

inline void ed_add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    gf_sub(a, p[1], p[0]); gf_sub(t, q[1], q[0]); gf_mul(a, a, t);
    gf_add(b, p[0], p[1]); gf_add(t, q[0], q[1]); gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]); gf_mul(c, c, ED_D2);
    gf_mul(d, p[2], q[2]); gf_add(d, d, d);
    gf_sub(e, b, a); gf_sub(f, d, c); gf_add(g, d, c); gf_add(h, b, a);
    gf_mul(p[0], e, f); gf_mul(p[1], h, g); gf_mul(p[2], g, f); gf_mul(p[3], e, h);
}

inline void cswap(gf p[4], gf q[4], uint8_t b) {
    for (int i = 0; i < 4; ++i) sel25519(p[i], q[i], b);
}

inline void ed_pack(uint8_t* r, gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= par25519(tx) << 7;
}

inline void scalarmult(gf p[4], gf q[4], const uint8_t* s) {
    gf_set(p[0], GF0); gf_set(p[1], GF1); gf_set(p[2], GF1); gf_set(p[3], GF0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (s[i / 8] >> (i & 7)) & 1;
        cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        cswap(p, q, b);
    }
}

inline void scalarbase(gf p[4], const uint8_t* s) {
    gf q[4];
    gf_set(q[0], ED_X); gf_set(q[1], ED_Y); gf_set(q[2], GF1); gf_mul(q[3], ED_X, ED_Y);
    scalarmult(p, q, s);
}

inline int unpackneg(gf r[4], const uint8_t p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    gf_set(r[2], GF1);
    unpack25519(r[1], p);
    gf_sqr(num, r[1]);
    gf_mul(den, num, ED_D);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);
    gf_sqr(den2, den);
    gf_sqr(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);
    pow2523(t, t);
    gf_mul(t, t, num); gf_mul(t, t, den); gf_mul(t, t, den);
    gf_mul(r[0], t, den);
    gf_sqr(chk, r[0]); gf_mul(chk, chk, den);
    if (neq25519(chk, num)) gf_mul(r[0], r[0], ED_I);
    gf_sqr(chk, r[0]); gf_mul(chk, chk, den);
    if (neq25519(chk, num)) return -1;
    if (par25519(r[0]) == (p[31] >> 7)) gf_sub(r[0], GF0, r[0]);
    gf_mul(r[3], r[0], r[1]);
    return 0;
}

inline void modL(uint8_t* r, int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * static_cast<int64_t>(ED_L[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(ED_L[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) x[j] -= carry * static_cast<int64_t>(ED_L[j]);
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<uint8_t>(x[i] & 255);
    }
}

inline void reduce_scalar(uint8_t r[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = static_cast<int64_t>(r[i]);
    for (int i = 0; i < 64; ++i) r[i] = 0;
    modL(r, x);
}

inline bool s_lt_L(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < ED_L[i]) return true;
        if (s[i] > ED_L[i]) return false;
    }
    return false;
}

inline std::array<uint8_t, 32> ed_derive_pubkey(const uint8_t seed[32]) {
    auto d = sha512_bytes(seed, 32);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    gf p[4];
    scalarbase(p, d.data());
    std::array<uint8_t, 32> pk{};
    ed_pack(pk.data(), p);
    return pk;
}

inline std::array<uint8_t, 64> ed_sign_bytes(const uint8_t seed[32], const uint8_t* msg, size_t msg_len) {
    auto d = sha512_bytes(seed, 32);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    auto pk = ed_derive_pubkey(seed);
    std::vector<uint8_t> r_in;
    r_in.reserve(32 + msg_len);
    r_in.insert(r_in.end(), d.begin() + 32, d.end());
    r_in.insert(r_in.end(), msg, msg + msg_len);
    auto r = sha512_bytes(r_in.data(), r_in.size());
    reduce_scalar(r.data());
    gf p[4];
    scalarbase(p, r.data());
    std::array<uint8_t, 64> sig{};
    ed_pack(sig.data(), p);
    std::vector<uint8_t> h_in;
    h_in.reserve(64 + msg_len);
    h_in.insert(h_in.end(), sig.begin(), sig.begin() + 32);
    h_in.insert(h_in.end(), pk.begin(), pk.end());
    h_in.insert(h_in.end(), msg, msg + msg_len);
    auto h = sha512_bytes(h_in.data(), h_in.size());
    reduce_scalar(h.data());
    int64_t x[64]{};
    for (int i = 0; i < 32; ++i) x[i] = static_cast<int64_t>(r[i]);
    for (int i = 0; i < 32; ++i)
        for (int j = 0; j < 32; ++j)
            x[i + j] += static_cast<int64_t>(h[i]) * static_cast<int64_t>(d[j]);
    modL(sig.data() + 32, x);
    return sig;
}

inline bool ed_verify_bytes(const uint8_t pk[32], const uint8_t* msg, size_t msg_len, const uint8_t sig[64]) {
    if ((sig[63] & 224) != 0 || !s_lt_L(sig + 32)) return false;
    gf p[4], q[4];
    if (unpackneg(q, pk) != 0) return false;
    std::vector<uint8_t> h_in;
    h_in.reserve(64 + msg_len);
    h_in.insert(h_in.end(), sig, sig + 32);
    h_in.insert(h_in.end(), pk, pk + 32);
    h_in.insert(h_in.end(), msg, msg + msg_len);
    auto h = sha512_bytes(h_in.data(), h_in.size());
    reduce_scalar(h.data());
    scalarmult(p, q, h.data());
    scalarbase(q, sig + 32);
    ed_add(p, q);
    uint8_t check[32]{};
    ed_pack(check, p);
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (check[i] ^ sig[i]);
    return diff == 0;
}

inline std::string base58_encode(const std::vector<uint8_t>& input) {
    static constexpr char kAlphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    size_t zeros = 0;
    while (zeros < input.size() && input[zeros] == 0) ++zeros;
    std::vector<uint8_t> b58(input.size() * 138 / 100 + 2, 0);
    size_t length = 0;
    for (size_t idx = zeros; idx < input.size(); ++idx) {
        uint32_t carry = input[idx];
        size_t i = 0;
        for (auto it = b58.rbegin(); (carry != 0 || i < length) && it != b58.rend(); ++it, ++i) {
            carry += 256U * (*it);
            *it = static_cast<uint8_t>(carry % 58U);
            carry /= 58U;
        }
        length = i;
    }
    auto it = b58.begin() + static_cast<std::ptrdiff_t>(b58.size() - length);
    while (it != b58.end() && *it == 0) ++it;
    std::string out(zeros, '1');
    while (it != b58.end()) {
        out.push_back(kAlphabet[*it]);
        ++it;
    }
    return out;
}

inline bool base58_decode(const std::string& str, std::vector<uint8_t>& out) {
    static constexpr char kAlphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    size_t zeros = 0;
    while (zeros < str.size() && str[zeros] == '1') ++zeros;
    std::vector<uint8_t> b256(str.size() * 733 / 1000 + 2, 0);
    size_t length = 0;
    for (size_t idx = zeros; idx < str.size(); ++idx) {
        const char* pos = std::strchr(kAlphabet, str[idx]);
        if (!pos) return false;
        uint32_t carry = static_cast<uint32_t>(pos - kAlphabet);
        size_t i = 0;
        for (auto it = b256.rbegin(); (carry != 0 || i < length) && it != b256.rend(); ++it, ++i) {
            carry += 58U * (*it);
            *it = static_cast<uint8_t>(carry % 256U);
            carry /= 256U;
        }
        length = i;
    }
    auto it = b256.begin() + static_cast<std::ptrdiff_t>(b256.size() - length);
    while (it != b256.end() && *it == 0) ++it;
    out.assign(zeros, 0);
    out.insert(out.end(), it, b256.end());
    return true;
}

// --- Sockets / Channels / Mutexes / Processes ---
#ifdef _WIN32
using NativeSock = SOCKET;
inline constexpr NativeSock kInvalidSock = INVALID_SOCKET;
inline void ensure_wsa_init() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}
inline void close_native_sock(NativeSock s) { closesocket(s); }
inline void set_nonblocking(NativeSock s, bool nb) {
    u_long mode = nb ? 1 : 0;
    ioctlsocket(s, FIONBIO, &mode);
}
#else
using NativeSock = int;
inline constexpr NativeSock kInvalidSock = -1;
inline void ensure_wsa_init() {}
inline void close_native_sock(NativeSock s) { close(s); }
inline void set_nonblocking(NativeSock s, bool nb) {
    int flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0) fcntl(s, F_SETFL, nb ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
}
#endif

inline bool resolve_ipv4_endpoint(const std::string& host, int64_t port, sockaddr_in& out) {
    std::memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_port = htons(static_cast<uint16_t>(port));
    if (host.empty()) {
        out.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return true;
    }
    if (::inet_pton(AF_INET, host.c_str(), &out.sin_addr) == 1) {
        return true;
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
        if (res != nullptr) ::freeaddrinfo(res);
        return false;
    }
    bool found = false;
    for (addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET && cur->ai_addr != nullptr &&
            cur->ai_addrlen >= static_cast<decltype(cur->ai_addrlen)>(sizeof(sockaddr_in))) {
            std::memcpy(&out, cur->ai_addr, sizeof(sockaddr_in));
            out.sin_port = htons(static_cast<uint16_t>(port));
            found = true;
            break;
        }
    }
    ::freeaddrinfo(res);
    return found;
}

struct RuntimeTables {
    std::mutex mu;
    int64_t next_id = 1;
    std::unordered_map<int64_t, NativeSock> sockets;
    std::unordered_map<int64_t, std::shared_ptr<std::mutex>> mutexes;
    struct Chan {
        std::mutex m;
        std::condition_variable cv;
        std::deque<std::string> q;
    };
    std::unordered_map<int64_t, std::shared_ptr<Chan>> chans;
#ifdef _WIN32
    std::unordered_map<int64_t, HANDLE> procs;
    uint64_t prev_idle = 0;
    uint64_t prev_kernel = 0;
    uint64_t prev_user = 0;
    bool has_prev_cpu = false;
#else
    uint64_t prev_total = 0;
    uint64_t prev_idle_j = 0;
    bool has_prev_cpu = false;
#endif
};

inline RuntimeTables& rt_tables() {
    static RuntimeTables t;
    return t;
}

inline int64_t register_sock(NativeSock s) {
    auto& rt = rt_tables();
    std::lock_guard<std::mutex> lk(rt.mu);
    int64_t id = rt.next_id++;
    rt.sockets[id] = s;
    return id;
}

inline NativeSock lookup_sock(int64_t id) {
    auto& rt = rt_tables();
    std::lock_guard<std::mutex> lk(rt.mu);
    auto it = rt.sockets.find(id);
    return (it == rt.sockets.end()) ? kInvalidSock : it->second;
}

inline bool send_all_sock(NativeSock s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = ::send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(len - sent), 0);
#else
        ssize_t n = ::send(s, data + sent, len - sent, MSG_NOSIGNAL);
#endif
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline int recv_exact_timed(NativeSock s, uint8_t* dst, size_t len, int64_t timeout_ms) {
    size_t got = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<int64_t>(0, timeout_ms));
    while (got < len) {
        if (got == 0 && timeout_ms >= 0) {
            auto now = std::chrono::steady_clock::now();
            auto rem = (now < deadline)
                ? std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()
                : 0;
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(s, &rfds);
            timeval tv{};
            tv.tv_sec = static_cast<long>(rem / 1000);
            tv.tv_usec = static_cast<long>((rem % 1000) * 1000);
#ifdef _WIN32
            int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
            int rc = ::select(s + 1, &rfds, nullptr, nullptr, &tv);
#endif
            if (rc == 0) return -2;
            if (rc < 0) return -1;
        }
#ifdef _WIN32
        int n = ::recv(s, reinterpret_cast<char*>(dst + got), static_cast<int>(len - got), 0);
#else
        ssize_t n = ::recv(s, dst + got, len - got, 0);
#endif
        if (n == 0) return -3;
        if (n < 0) return -1;
        got += static_cast<size_t>(n);
    }
    return 0;
}

} // namespace detail_sys

// ============================================================================
// Public Jew++ Builtin Library API (<בית_כנסת>)
// ============================================================================

inline std::vector<uint8_t> bytes_empty() {
    return {};
}

inline std::vector<uint8_t> bytes_from_str(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

inline std::string bytes_to_str(const std::vector<uint8_t>& b) {
    return std::string(b.begin(), b.end());
}

inline std::vector<uint8_t> bytes_from_hex(const std::string& hex) {
    std::vector<uint8_t> out;
    detail_sys::from_hex_exact(hex, out, 0);
    return out;
}

inline std::string bytes_to_hex(const std::vector<uint8_t>& b) {
    return detail_sys::to_hex_lower(b.data(), b.size());
}

inline int64_t bytes_sum(const std::vector<uint8_t>& b) {
    int64_t s = 0;
    for (uint8_t v : b) s += static_cast<int64_t>(v);
    return s;
}

inline void bytes_push(std::vector<uint8_t>& b, int64_t v) {
    assert_not_shabbat("bytes_push");
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}

inline int64_t bytes_at(const std::vector<uint8_t>& b, int64_t idx) {
    if (idx < 0 || static_cast<size_t>(idx) >= b.size()) {
        std::cerr << "\nERR_BOUNDS_VIOLATION: Byte index " << idx << " out of bounds.\n" << std::flush;
        std::abort();
    }
    return static_cast<int64_t>(b[static_cast<size_t>(idx)]);
}

inline std::string blake3_hex(const std::string& input) {
    auto d = detail_sys::blake3_bytes_raw(reinterpret_cast<const uint8_t*>(input.data()), input.size());
    return detail_sys::to_hex_lower(d.data(), d.size());
}

inline std::vector<uint8_t> blake3_str_bytes(const std::string& input) {
    auto d = detail_sys::blake3_bytes_raw(reinterpret_cast<const uint8_t*>(input.data()), input.size());
    return std::vector<uint8_t>(d.begin(), d.end());
}

inline std::vector<uint8_t> blake3_bytes(const std::vector<uint8_t>& input) {
    auto d = detail_sys::blake3_bytes_raw(input.data(), input.size());
    return std::vector<uint8_t>(d.begin(), d.end());
}

inline std::string sha256_hex(const std::string& input) {
    auto d = detail_sys::sha256_bytes_raw(reinterpret_cast<const uint8_t*>(input.data()), input.size());
    return detail_sys::to_hex_lower(d.data(), d.size());
}

inline std::vector<uint8_t> sha256_bytes(const std::vector<uint8_t>& input) {
    auto d = detail_sys::sha256_bytes_raw(input.data(), input.size());
    return std::vector<uint8_t>(d.begin(), d.end());
}

inline int64_t gematria_digest_sum(const std::string& hex_digest) {
    std::vector<uint8_t> raw;
    if (!detail_sys::from_hex_exact(hex_digest, raw, 32)) return -1;
    int64_t sum = 0;
    for (uint8_t b : raw) sum += static_cast<int64_t>(b);
    return sum;
}

inline std::string ed25519_gen_key() {
    std::array<uint8_t, 32> seed{};
    std::random_device rd;
    for (size_t i = 0; i < seed.size(); i += 4) {
        uint32_t r = rd();
        seed[i] = static_cast<uint8_t>(r & 0xFF);
        seed[i + 1] = static_cast<uint8_t>((r >> 8) & 0xFF);
        seed[i + 2] = static_cast<uint8_t>((r >> 16) & 0xFF);
        seed[i + 3] = static_cast<uint8_t>((r >> 24) & 0xFF);
    }
    return detail_sys::to_hex_lower(seed.data(), seed.size());
}

inline std::string ed25519_seed_from_str(const std::string& tag) {
    return blake3_hex(tag);
}

inline std::string ed25519_pubkey(const std::string& priv_hex) {
    std::vector<uint8_t> seed;
    if (!detail_sys::from_hex_exact(priv_hex, seed, 32)) return "";
    auto pk = detail_sys::ed_derive_pubkey(seed.data());
    return detail_sys::to_hex_lower(pk.data(), pk.size());
}

inline std::string ed25519_sign(const std::string& priv_hex, const std::string& msg) {
    std::vector<uint8_t> seed;
    if (!detail_sys::from_hex_exact(priv_hex, seed, 32)) return "";
    auto sig = detail_sys::ed_sign_bytes(seed.data(), reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    return detail_sys::to_hex_lower(sig.data(), sig.size());
}

inline TriBool ed25519_verify(const std::string& pub_hex, const std::string& msg, const std::string& sig_hex) {
    std::vector<uint8_t> pk, sig;
    if (!detail_sys::from_hex_exact(pub_hex, pk, 32) || !detail_sys::from_hex_exact(sig_hex, sig, 64)) {
        return TriBool::from_bool(false);
    }
    bool ok = detail_sys::ed_verify_bytes(pk.data(), reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig.data());
    return TriBool::from_bool(ok);
}

inline std::string address_from_pubkey(const std::string& pub_hex) {
    std::vector<uint8_t> pk;
    if (!detail_sys::from_hex_exact(pub_hex, pk, 32)) return "";
    auto digest = detail_sys::blake3_bytes_raw(pk.data(), pk.size());
    auto csum = detail_sys::blake3_bytes_raw(digest.data(), 20);
    std::vector<uint8_t> payload(24);
    std::memcpy(payload.data(), digest.data(), 20);
    std::memcpy(payload.data() + 20, csum.data(), 4);
    return "SHK1" + detail_sys::base58_encode(payload);
}

inline TriBool is_valid_address(const std::string& addr) {
    if (addr == "SHK1TzedakahPoo1111111111111111111111") return TriBool::from_bool(true);
    if (addr.size() <= 4 || addr.compare(0, 4, "SHK1") != 0) return TriBool::from_bool(false);
    std::vector<uint8_t> payload;
    if (!detail_sys::base58_decode(addr.substr(4), payload) || payload.size() != 24) {
        return TriBool::from_bool(false);
    }
    auto csum = detail_sys::blake3_bytes_raw(payload.data(), 20);
    bool eq = (std::memcmp(payload.data() + 20, csum.data(), 4) == 0);
    return TriBool::from_bool(eq);
}

inline TriBool meets_difficulty(const std::string& hash_hex, int64_t zero_bits) {
    if (zero_bits <= 0) return TriBool::from_bool(true);
    std::vector<uint8_t> h;
    if (!detail_sys::from_hex_exact(hash_hex, h, 32)) return TriBool::from_bool(false);
    int64_t full = zero_bits / 8;
    int64_t rem = zero_bits % 8;
    if (full > 32) return TriBool::from_bool(false);
    for (int64_t i = 0; i < full; ++i) {
        if (h[static_cast<size_t>(i)] != 0) return TriBool::from_bool(false);
    }
    if (rem > 0 && full < 32) {
        uint8_t mask = static_cast<uint8_t>(0xFFU << (8 - rem));
        if ((h[static_cast<size_t>(full)] & mask) != 0) return TriBool::from_bool(false);
    }
    return TriBool::from_bool(true);
}

inline void write_be32(std::string& out, uint32_t v) {
    out.push_back(static_cast<char>((v >> 24) & 0xFF));
    out.push_back(static_cast<char>((v >> 16) & 0xFF));
    out.push_back(static_cast<char>((v >> 8) & 0xFF));
    out.push_back(static_cast<char>(v & 0xFF));
}

inline uint32_t read_be32(const char* p) {
    return (static_cast<uint32_t>(static_cast<uint8_t>(p[0])) << 24) |
           (static_cast<uint32_t>(static_cast<uint8_t>(p[1])) << 16) |
           (static_cast<uint32_t>(static_cast<uint8_t>(p[2])) << 8) |
           static_cast<uint32_t>(static_cast<uint8_t>(p[3]));
}

inline std::string pack_binary(const std::vector<std::string>& fields) {
    std::string out;
    write_be32(out, static_cast<uint32_t>(fields.size()));
    for (const auto& f : fields) {
        write_be32(out, static_cast<uint32_t>(f.size()));
        out.append(f);
    }
    return out;
}

inline Result<std::vector<std::string>, std::string> unpack_binary(const std::string& raw) {
    if (raw.size() < 4) return Result<std::vector<std::string>, std::string>::err("ERR_CODEC_TRUNCATED_HEADER");
    uint32_t count = read_be32(raw.data());
    if (count > 1000000U) return Result<std::vector<std::string>, std::string>::err("ERR_CODEC_FIELD_LIMIT");
    size_t pos = 4;
    std::vector<std::string> fields;
    fields.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (pos + 4 > raw.size()) return Result<std::vector<std::string>, std::string>::err("ERR_CODEC_TRUNCATED_LEN");
        uint32_t flen = read_be32(raw.data() + pos);
        pos += 4;
        if (pos + flen > raw.size()) return Result<std::vector<std::string>, std::string>::err("ERR_CODEC_TRUNCATED_PAYLOAD");
        fields.emplace_back(raw.data() + pos, flen);
        pos += flen;
    }
    return Result<std::vector<std::string>, std::string>::ok(std::move(fields));
}

inline Result<int64_t, std::string> net_listen(const std::string& host, int64_t port) {
    detail_sys::ensure_wsa_init();
    auto s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == detail_sys::kInvalidSock) {
        return Result<int64_t, std::string>::err("ERR_NET_SOCKET_CREATE");
    }
    int opt = 1;
#ifdef _WIN32
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
#else
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif
    sockaddr_in addr{};
    std::string h = host.empty() ? std::string("127.0.0.1") : host;
    if (h == "0.0.0.0") {
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(port));
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (!detail_sys::resolve_ipv4_endpoint(h, port, addr)) {
        detail_sys::close_native_sock(s);
        return Result<int64_t, std::string>::err("ERR_NET_DNS_RESOLVE: " + h);
    }
    if (::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(s, 64) != 0) {
        detail_sys::close_native_sock(s);
        return Result<int64_t, std::string>::err("ERR_NET_BIND_LISTEN: " + h + ":" + std::to_string(port));
    }
    return Result<int64_t, std::string>::ok(detail_sys::register_sock(s));
}

inline Result<int64_t, std::string> net_accept(int64_t listener_id, int64_t timeout_ms) {
    auto ls = detail_sys::lookup_sock(listener_id);
    if (ls == detail_sys::kInvalidSock) return Result<int64_t, std::string>::err("ERR_NET_INVALID_HANDLE");
    if (timeout_ms >= 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ls, &rfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(timeout_ms / 1000);
        tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
#ifdef _WIN32
        int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = ::select(ls + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (rc == 0) return Result<int64_t, std::string>::err("TIMEOUT");
        if (rc < 0) return Result<int64_t, std::string>::err("ERR_NET_SELECT");
    }
    auto cs = ::accept(ls, nullptr, nullptr);
    if (cs == detail_sys::kInvalidSock) return Result<int64_t, std::string>::err("ERR_NET_ACCEPT");
    return Result<int64_t, std::string>::ok(detail_sys::register_sock(cs));
}

inline Result<int64_t, std::string> net_connect(const std::string& host, int64_t port, int64_t timeout_ms) {
    detail_sys::ensure_wsa_init();
    std::string h = host.empty() ? std::string("127.0.0.1") : host;
    sockaddr_in addr{};
    if (!detail_sys::resolve_ipv4_endpoint(h, port, addr)) {
        return Result<int64_t, std::string>::err("ERR_NET_DNS_RESOLVE: " + h);
    }
    auto s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == detail_sys::kInvalidSock) return Result<int64_t, std::string>::err("ERR_NET_SOCKET_CREATE");
    detail_sys::set_nonblocking(s, true);
    int rc = ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc != 0) {
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            detail_sys::close_native_sock(s);
            return Result<int64_t, std::string>::err("ERR_NET_CONNECT_REFUSED: " + h + ":" + std::to_string(port));
        }
#else
        if (errno != EINPROGRESS) {
            detail_sys::close_native_sock(s);
            return Result<int64_t, std::string>::err("ERR_NET_CONNECT_REFUSED: " + h + ":" + std::to_string(port));
        }
#endif
        fd_set wfds, efds;
        FD_ZERO(&wfds); FD_ZERO(&efds);
        FD_SET(s, &wfds); FD_SET(s, &efds);
        int64_t ms = std::max<int64_t>(50, timeout_ms);
        timeval tv{};
        tv.tv_sec = static_cast<long>(ms / 1000);
        tv.tv_usec = static_cast<long>((ms % 1000) * 1000);
#ifdef _WIN32
        int sel = ::select(0, nullptr, &wfds, &efds, &tv);
#else
        int sel = ::select(s + 1, nullptr, &wfds, &efds, &tv);
#endif
        int so_err = 0;
#ifdef _WIN32
        int slen = sizeof(so_err);
        ::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
#else
        socklen_t slen = sizeof(so_err);
        ::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen);
#endif
        if (sel <= 0 || FD_ISSET(s, &efds) || so_err != 0) {
            detail_sys::close_native_sock(s);
            return Result<int64_t, std::string>::err("ERR_NET_CONNECT_TIMEOUT: " + h + ":" + std::to_string(port));
        }
    }
    detail_sys::set_nonblocking(s, false);
    return Result<int64_t, std::string>::ok(detail_sys::register_sock(s));
}

inline Result<int64_t, std::string> net_send_frame(int64_t sock_id, const std::string& payload) {
    auto s = detail_sys::lookup_sock(sock_id);
    if (s == detail_sys::kInvalidSock) return Result<int64_t, std::string>::err("ERR_NET_INVALID_HANDLE");
    if (payload.size() > 16U * 1024U * 1024U) {
        return Result<int64_t, std::string>::err("ERR_NET_FRAME_LIMIT");
    }
    uint32_t len = static_cast<uint32_t>(payload.size());
    uint8_t hdr[4] = {
        static_cast<uint8_t>((len >> 24) & 0xFF),
        static_cast<uint8_t>((len >> 16) & 0xFF),
        static_cast<uint8_t>((len >> 8) & 0xFF),
        static_cast<uint8_t>(len & 0xFF)
    };
    if (!detail_sys::send_all_sock(s, hdr, 4) ||
        (!payload.empty() && !detail_sys::send_all_sock(s, reinterpret_cast<const uint8_t*>(payload.data()), payload.size()))) {
        return Result<int64_t, std::string>::err("ERR_NET_SEND_FAILED");
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(4 + payload.size()));
}

inline Result<std::string, std::string> net_recv_frame(int64_t sock_id, int64_t timeout_ms) {
    auto s = detail_sys::lookup_sock(sock_id);
    if (s == detail_sys::kInvalidSock) return Result<std::string, std::string>::err("ERR_NET_INVALID_HANDLE");
    uint8_t hdr[4]{};
    int rc = detail_sys::recv_exact_timed(s, hdr, 4, timeout_ms);
    if (rc == -2) return Result<std::string, std::string>::err("TIMEOUT");
    if (rc == -3) return Result<std::string, std::string>::err("EOF");
    if (rc != 0) return Result<std::string, std::string>::err("ERR_NET_RECV_FAILED");
    uint32_t len = detail_sys::load_be32_u8(hdr);
    if (len == 0 || len > 16U * 1024U * 1024U) {
        return Result<std::string, std::string>::err("ERR_NET_INVALID_FRAME_LEN");
    }
    std::string buf(len, '\0');
    int brc = detail_sys::recv_exact_timed(s, reinterpret_cast<uint8_t*>(buf.data()), len, std::max<int64_t>(2000, timeout_ms));
    if (brc == -3) return Result<std::string, std::string>::err("EOF");
    if (brc != 0) return Result<std::string, std::string>::err("ERR_NET_TRUNCATED_BODY");
    return Result<std::string, std::string>::ok(std::move(buf));
}

inline std::vector<int64_t> net_select(const std::vector<int64_t>& sock_ids, int64_t timeout_ms) {
    std::vector<int64_t> ready;
    if (sock_ids.empty()) return ready;
    fd_set rfds;
    FD_ZERO(&rfds);
    std::vector<std::pair<int64_t, detail_sys::NativeSock>> pairs;
    detail_sys::NativeSock maxfd = 0;
    for (int64_t id : sock_ids) {
        auto s = detail_sys::lookup_sock(id);
        if (s != detail_sys::kInvalidSock) {
            FD_SET(s, &rfds);
            pairs.emplace_back(id, s);
            if (s > maxfd) maxfd = s;
        }
    }
    if (pairs.empty()) return ready;
    int64_t ms = std::max<int64_t>(0, timeout_ms);
    timeval tv{};
    tv.tv_sec = static_cast<long>(ms / 1000);
    tv.tv_usec = static_cast<long>((ms % 1000) * 1000);
#ifdef _WIN32
    int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
    int rc = ::select(maxfd + 1, &rfds, nullptr, nullptr, &tv);
#endif
    if (rc > 0) {
        for (const auto& kv : pairs) {
            if (FD_ISSET(kv.second, &rfds)) ready.push_back(kv.first);
        }
    }
    return ready;
}

inline void net_close(int64_t sock_id) {
    detail_sys::NativeSock s = detail_sys::kInvalidSock;
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        auto it = rt.sockets.find(sock_id);
        if (it != rt.sockets.end()) {
            s = it->second;
            rt.sockets.erase(it);
        }
    }
    if (s != detail_sys::kInvalidSock) detail_sys::close_native_sock(s);
}

inline int64_t time_now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

inline int64_t time_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

inline TriBool is_utc_shabbat_at(int64_t unix_secs) {
    std::time_t t = static_cast<std::time_t>(unix_secs);
    std::tm tm_utc{};
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &t) != 0) return TriBool::from_bool(false);
#else
    if (!gmtime_r(&t, &tm_utc)) return TriBool::from_bool(false);
#endif
    bool active = (tm_utc.tm_wday == 5 && tm_utc.tm_hour >= 18) ||
                  (tm_utc.tm_wday == 6 && tm_utc.tm_hour < 18);
    return TriBool::from_bool(active);
}

inline TriBool is_utc_shabbat_now() {
    return is_utc_shabbat_at(time_now_secs());
}

inline void sleep_ms(int64_t ms) {
    if (ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

inline int64_t mutex_new() {
    auto& rt = detail_sys::rt_tables();
    std::lock_guard<std::mutex> lk(rt.mu);
    int64_t id = rt.next_id++;
    rt.mutexes[id] = std::make_shared<std::mutex>();
    return id;
}

inline void mutex_lock(int64_t id) {
    std::shared_ptr<std::mutex> m;
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        auto it = rt.mutexes.find(id);
        if (it != rt.mutexes.end()) m = it->second;
    }
    if (m) m->lock();
}

inline void mutex_unlock(int64_t id) {
    std::shared_ptr<std::mutex> m;
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        auto it = rt.mutexes.find(id);
        if (it != rt.mutexes.end()) m = it->second;
    }
    if (m) m->unlock();
}

inline int64_t chan_new() {
    auto& rt = detail_sys::rt_tables();
    std::lock_guard<std::mutex> lk(rt.mu);
    int64_t id = rt.next_id++;
    rt.chans[id] = std::make_shared<detail_sys::RuntimeTables::Chan>();
    return id;
}

inline void chan_send(int64_t id, const std::string& msg) {
    std::shared_ptr<detail_sys::RuntimeTables::Chan> ch;
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        auto it = rt.chans.find(id);
        if (it != rt.chans.end()) ch = it->second;
    }
    if (ch) {
        {
            std::lock_guard<std::mutex> lk(ch->m);
            ch->q.push_back(msg);
        }
        ch->cv.notify_one();
    }
}

inline Result<std::string, std::string> chan_recv(int64_t id, int64_t timeout_ms) {
    std::shared_ptr<detail_sys::RuntimeTables::Chan> ch;
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        auto it = rt.chans.find(id);
        if (it != rt.chans.end()) ch = it->second;
    }
    if (!ch) return Result<std::string, std::string>::err("ERR_CHAN_INVALID_HANDLE");
    std::unique_lock<std::mutex> lk(ch->m);
    if (ch->q.empty() && timeout_ms != 0) {
        if (timeout_ms < 0) {
            ch->cv.wait(lk, [&]() { return !ch->q.empty(); });
        } else {
            ch->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&]() { return !ch->q.empty(); });
        }
    }
    if (ch->q.empty()) return Result<std::string, std::string>::err("TIMEOUT");
    std::string out = std::move(ch->q.front());
    ch->q.pop_front();
    return Result<std::string, std::string>::ok(std::move(out));
}

inline Result<int64_t, std::string> spawn_process(const std::string& exe, const std::vector<std::string>& args) {
#ifdef _WIN32
    auto quote_win = [](const std::string& s) {
        if (s.empty() || s.find_first_of(" \t\"") != std::string::npos) {
            std::string q = "\"";
            for (char c : s) {
                if (c == '"') q += "\\\"";
                else q.push_back(c);
            }
            q.push_back('"');
            return q;
        }
        return s;
    };
    std::string cmd = quote_win(exe);
    for (const auto& a : args) {
        cmd.push_back(' ');
        cmd += quote_win(a);
    }
    int wlen = MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(), -1, nullptr, 0);
    std::wstring wcmd(static_cast<size_t>(std::max(1, wlen)), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, cmd.c_str(), -1, wcmd.data(), wlen);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, wcmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return Result<int64_t, std::string>::err("ERR_PROC_SPAWN_FAILED: " + exe);
    }
    CloseHandle(pi.hThread);
    int64_t pid = static_cast<int64_t>(pi.dwProcessId);
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        rt.procs[pid] = pi.hProcess;
    }
    return Result<int64_t, std::string>::ok(pid);
#else
    pid_t pid = ::fork();
    if (pid < 0) return Result<int64_t, std::string>::err("ERR_PROC_FORK_FAILED");
    if (pid == 0) {
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(exe.c_str()));
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execvp(exe.c_str(), argv.data());
        _exit(127);
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(pid));
#endif
}

inline void kill_process(int64_t pid) {
#ifdef _WIN32
    HANDLE h = nullptr;
    {
        auto& rt = detail_sys::rt_tables();
        std::lock_guard<std::mutex> lk(rt.mu);
        auto it = rt.procs.find(pid);
        if (it != rt.procs.end()) {
            h = it->second;
            rt.procs.erase(it);
        }
    }
    if (!h && pid > 0) h = OpenProcess(PROCESS_TERMINATE, FALSE, static_cast<DWORD>(pid));
    if (h) { TerminateProcess(h, 0); CloseHandle(h); }
#else
    if (pid > 0) ::kill(static_cast<pid_t>(pid), SIGTERM);
#endif
}

// --- Host CPU Load & Temperature Telemetry (tenths of % and tenths of °C) ---

inline int64_t sys_cpu_load_tenths() {
    if (auto sim = read_env_var("SHEKELD_SIM_LOAD_TENTHS")) {
        char* endp = nullptr;
        long long v = std::strtoll(sim->c_str(), &endp, 10);
        if (endp != sim->c_str()) return static_cast<int64_t>(v);
    }
#ifdef _WIN32
    auto ft_to_u64 = [](const FILETIME& ft) -> uint64_t {
        return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
    };
    FILETIME id{}, ke{}, us{};
    if (!GetSystemTimes(&id, &ke, &us)) return 0;
    uint64_t cur_i = ft_to_u64(id), cur_k = ft_to_u64(ke), cur_u = ft_to_u64(us);
    auto& rt = detail_sys::rt_tables();
    std::lock_guard<std::mutex> lk(rt.mu);
    if (!rt.has_prev_cpu) {
        rt.prev_idle = cur_i;
        rt.prev_kernel = cur_k;
        rt.prev_user = cur_u;
        rt.has_prev_cpu = true;
        return 50; // Initial warm-up nominal 5.0%
    }
    uint64_t di = cur_i - rt.prev_idle;
    uint64_t dk = cur_k - rt.prev_kernel;
    uint64_t du = cur_u - rt.prev_user;
    rt.prev_idle = cur_i; rt.prev_kernel = cur_k; rt.prev_user = cur_u;
    uint64_t total = dk + du;
    if (total == 0 || di > total) return 0;
    uint64_t busy = total - di;
    return static_cast<int64_t>((busy * 1000ULL) / total);
#else
    std::ifstream ifs("/proc/stat");
    std::string tag;
    uint64_t user = 0, nice = 0, sys = 0, idle = 0, iowait = 0, irq = 0, softirq = 0;
    if (!(ifs >> tag >> user >> nice >> sys >> idle >> iowait >> irq >> softirq)) return 50;
    uint64_t idle_all = idle + iowait;
    uint64_t total = user + nice + sys + idle_all + irq + softirq;
    auto& rt = detail_sys::rt_tables();
    std::lock_guard<std::mutex> lk(rt.mu);
    if (!rt.has_prev_cpu) {
        rt.prev_total = total;
        rt.prev_idle_j = idle_all;
        rt.has_prev_cpu = true;
        return 50;
    }
    uint64_t dt = total - rt.prev_total;
    uint64_t di = idle_all - rt.prev_idle_j;
    rt.prev_total = total;
    rt.prev_idle_j = idle_all;
    if (dt == 0 || di > dt) return 0;
    return static_cast<int64_t>(((dt - di) * 1000ULL) / dt);
#endif
}

inline int64_t sys_cpu_temp_tenths() {
    if (auto sim = read_env_var("SHEKELD_SIM_TEMP_TENTHS")) {
        char* endp = nullptr;
        long long v = std::strtoll(sim->c_str(), &endp, 10);
        if (endp != sim->c_str()) return static_cast<int64_t>(v);
    }
#ifndef _WIN32
    std::ifstream ifs("/sys/class/thermal/thermal_zone0/temp");
    int64_t millic = 0;
    if (ifs >> millic && millic > 0) {
        return millic / 100;
    }
#endif
    return 345; // Nominal 34.5 C baseline when hardware ACPI zone requires kernel privileges
}

template <typename K, typename V>
inline TriBool map_remove(Map<K, V>& m, const K& k) {
    return TriBool::from_bool(m.erase(k) > 0);
}

template <typename K, typename V>
inline std::vector<K> map_keys(const Map<K, V>& m) {
    std::vector<K> keys;
    keys.reserve(m.size());
    for (const auto& kv : m) keys.push_back(kv.first);
    if constexpr (std::is_same_v<K, std::string> || std::is_same_v<K, int64_t>) {
        std::sort(keys.begin(), keys.end());
    }
    return keys;
}

template <typename T>
inline void list_clear(std::vector<T>& v) {
    v.clear();
}

inline std::vector<std::string> str_split(const std::string& s, const std::string& sep) {
    std::vector<std::string> out;
    if (sep.empty()) {
        out.push_back(s);
        return out;
    }
    size_t start = 0;
    while (true) {
        size_t pos = s.find(sep, start);
        if (pos == std::string::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + sep.size();
    }
    return out;
}

inline std::string str_join(const std::vector<std::string>& v, const std::string& sep) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i > 0) out += sep;
        out += v[i];
    }
    return out;
}

inline std::string str_substr(const std::string& s, int64_t start, int64_t count) {
    if (start < 0) start = 0;
    size_t st = static_cast<size_t>(start);
    if (st >= s.size() || count <= 0) return "";
    return s.substr(st, static_cast<size_t>(count));
}

inline Result<int64_t, std::string> parse_int(const std::string& s) {
    if (s.empty()) return Result<int64_t, std::string>::err("ERR_PARSE_EMPTY_INT");
    char* end = nullptr;
    errno = 0;
    long long v = std::strtoll(s.c_str(), &end, 10);
    if (errno != 0 || end == s.c_str() || *end != '\0') {
        return Result<int64_t, std::string>::err("ERR_PARSE_INVALID_INT: " + s);
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(v));
}

inline Result<int64_t, std::string> file_append(const std::string& path, const std::string& data) {
    assert_not_shabbat("file_append");
    std::ofstream ofs(path, std::ios::binary | std::ios::app);
    if (!ofs.is_open()) return Result<int64_t, std::string>::err("ERR_IO_OPEN_APPEND: " + path);
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    ofs.flush();
    if (!ofs) return Result<int64_t, std::string>::err("ERR_IO_APPEND_FAILED: " + path);
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(data.size()));
}

inline Result<int64_t, std::string> file_write_atomic(const std::string& path, const std::string& data) {
    assert_not_shabbat("file_write_atomic");
    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return Result<int64_t, std::string>::err("ERR_IO_OPEN_TMP: " + tmp);
        ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
        ofs.flush();
        if (!ofs) return Result<int64_t, std::string>::err("ERR_IO_WRITE_TMP: " + tmp);
    }
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        std::filesystem::rename(tmp, path, ec);
        if (ec) return Result<int64_t, std::string>::err("ERR_IO_ATOMIC_RENAME: " + ec.message());
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(data.size()));
}

inline TriBool file_exists(const std::string& path) {
    std::error_code ec;
    return TriBool::from_bool(std::filesystem::exists(path, ec));
}

inline Result<int64_t, std::string> dir_create(const std::string& path) {
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    if (ec) return Result<int64_t, std::string>::err("ERR_IO_MKDIR: " + path + ": " + ec.message());
    return Result<int64_t, std::string>::ok(1);
}

template <typename T>
inline bool eq_bool(const T& a, const T& b) {
    using D = std::decay_t<T>;
    if constexpr (std::is_same_v<D, TriBool>) {
        return a.state() == b.state();
    } else if constexpr (std::is_same_v<D, Shekel>) {
        return a.raw() == b.raw();
    } else {
        return a == b;
    }
}

namespace detail_sys {

inline void append_u32_le_vec(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFU));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFU));
}

inline std::pair<std::array<uint8_t, 32>, std::array<uint8_t, 32>> derive_wallet_keys_v2(
    const std::vector<uint8_t>& salt,
    const std::string& password
) {
    std::string init_msg = "SHEKEL_WALLET_KDF_V2|";
    init_msg.append(reinterpret_cast<const char*>(salt.data()), salt.size());
    init_msg.push_back('|');
    init_msg.append(password);
    auto dk = blake3_bytes_raw(reinterpret_cast<const uint8_t*>(init_msg.data()), init_msg.size());

    std::vector<uint8_t> step_buf;
    step_buf.reserve(32 + salt.size() + 4);
    for (uint32_t iter = 1; iter < 65536U; ++iter) {
        step_buf.clear();
        step_buf.insert(step_buf.end(), dk.begin(), dk.end());
        step_buf.insert(step_buf.end(), salt.begin(), salt.end());
        append_u32_le_vec(step_buf, iter);
        dk = blake3_bytes_raw(step_buf.data(), step_buf.size());
    }

    std::vector<uint8_t> enc_in;
    enc_in.reserve(36);
    const char* enc_tag = "ENC|";
    enc_in.insert(enc_in.end(), enc_tag, enc_tag + 4);
    enc_in.insert(enc_in.end(), dk.begin(), dk.end());
    auto enc_key = blake3_bytes_raw(enc_in.data(), enc_in.size());

    std::vector<uint8_t> mac_in;
    mac_in.reserve(36);
    const char* mac_tag = "MAC|";
    mac_in.insert(mac_in.end(), mac_tag, mac_tag + 4);
    mac_in.insert(mac_in.end(), dk.begin(), dk.end());
    auto mac_key = blake3_bytes_raw(mac_in.data(), mac_in.size());
    return {enc_key, mac_key};
}

inline std::array<uint8_t, 32> wallet_ctr_block(
    const std::array<uint8_t, 32>& enc_key,
    const std::vector<uint8_t>& salt,
    uint32_t block_idx
) {
    std::vector<uint8_t> in;
    in.reserve(4 + 32 + salt.size() + 4);
    const char* ctr_tag = "CTR|";
    in.insert(in.end(), ctr_tag, ctr_tag + 4);
    in.insert(in.end(), enc_key.begin(), enc_key.end());
    in.insert(in.end(), salt.begin(), salt.end());
    append_u32_le_vec(in, block_idx);
    return blake3_bytes_raw(in.data(), in.size());
}

inline std::array<uint8_t, 32> wallet_mac_tag(
    const std::array<uint8_t, 32>& mac_key,
    const std::vector<uint8_t>& salt,
    const std::vector<uint8_t>& ciphertext
) {
    std::vector<uint8_t> in;
    in.reserve(4 + 32 + salt.size() + ciphertext.size());
    const char* tag_hdr = "TAG|";
    in.insert(in.end(), tag_hdr, tag_hdr + 4);
    in.insert(in.end(), mac_key.begin(), mac_key.end());
    in.insert(in.end(), salt.begin(), salt.end());
    in.insert(in.end(), ciphertext.begin(), ciphertext.end());
    return blake3_bytes_raw(in.data(), in.size());
}

inline std::string ascii_lower(std::string s) {
    for (char& ch : s) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return s;
}

inline std::string extract_xml_tag_value(const std::string& xml, const std::string& tag, size_t start_pos = 0) {
    std::string lower_xml = ascii_lower(xml);
    std::string open_tok = "<" + ascii_lower(tag);
    size_t p = lower_xml.find(open_tok, start_pos);
    if (p == std::string::npos) return "";
    size_t gt = xml.find('>', p);
    if (gt == std::string::npos) return "";
    std::string close_tok = "</" + ascii_lower(tag) + ">";
    size_t end_p = lower_xml.find(close_tok, gt + 1);
    if (end_p == std::string::npos) return "";
    std::string val = xml.substr(gt + 1, end_p - (gt + 1));
    while (!val.empty() && (val.front() == ' ' || val.front() == '\t' || val.front() == '\r' || val.front() == '\n')) val.erase(val.begin());
    while (!val.empty() && (val.back() == ' ' || val.back() == '\t' || val.back() == '\r' || val.back() == '\n')) val.pop_back();
    return val;
}

inline bool parse_http_url_v4(const std::string& url, std::string& host_out, int64_t& port_out, std::string& path_out) {
    std::string u = url;
    while (!u.empty() && (u.front() == ' ' || u.front() == '\t')) u.erase(u.begin());
    while (!u.empty() && (u.back() == ' ' || u.back() == '\t' || u.back() == '\r' || u.back() == '\n')) u.pop_back();
    if (u.size() < 8 || ascii_lower(u.substr(0, 7)) != "http://") return false;
    std::string rest = u.substr(7);
    size_t slash = rest.find('/');
    std::string authority = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    path_out = (slash == std::string::npos) ? "/" : rest.substr(slash);
    if (authority.empty()) return false;
    size_t colon = authority.rfind(':');
    if (colon != std::string::npos) {
        host_out = authority.substr(0, colon);
        std::string pstr = authority.substr(colon + 1);
        char* endp = nullptr;
        long long pv = std::strtoll(pstr.c_str(), &endp, 10);
        if (endp == pstr.c_str() || *endp != '\0' || pv < 1 || pv > 65535) return false;
        port_out = static_cast<int64_t>(pv);
    } else {
        host_out = authority;
        port_out = 80;
    }
    return !host_out.empty();
}

inline std::string recv_http_text_until_close(NativeSock s, int64_t timeout_ms, size_t max_bytes = 131072) {
    std::string resp;
    char buf[2048];
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (resp.size() < max_bytes) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(rem_ms / 1000);
        tv.tv_usec = static_cast<long>((rem_ms % 1000) * 1000);
#ifdef _WIN32
        int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = ::select(s + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (rc <= 0) break;
#ifdef _WIN32
        int n = ::recv(s, buf, sizeof(buf), 0);
#else
        ssize_t n = ::recv(s, buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
    }
    return resp;
}

inline int parse_http_status_code(const std::string& resp) {
    size_t sp1 = resp.find(' ');
    if (sp1 == std::string::npos || resp.substr(0, 5) != "HTTP/") return 0;
    size_t sp2 = resp.find_first_of(" \r\n", sp1 + 1);
    std::string code_str = (sp2 == std::string::npos) ? resp.substr(sp1 + 1) : resp.substr(sp1 + 1, sp2 - sp1 - 1);
    return std::atoi(code_str.c_str());
}

inline std::string query_local_lan_ip_for_target(const sockaddr_in& peer_addr) {
    NativeSock us = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (us == kInvalidSock) return "";
    if (::connect(us, reinterpret_cast<const sockaddr*>(&peer_addr), sizeof(peer_addr)) != 0) {
        close_native_sock(us);
        return "";
    }
    sockaddr_in local{};
#ifdef _WIN32
    int len = sizeof(local);
#else
    socklen_t len = sizeof(local);
#endif
    std::string ip_out;
    if (::getsockname(us, reinterpret_cast<sockaddr*>(&local), &len) == 0) {
        char buf[64]{};
        if (::inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf))) {
            ip_out = buf;
        }
    }
    close_native_sock(us);
    return ip_out;
}

} // namespace detail_sys

inline Result<std::string, std::string> wallet_encrypt_secret(const std::string& plaintext, const std::string& password) {
    if (password.empty()) {
        return Result<std::string, std::string>::err("ERR_WALLET_EMPTY_PASSWORD: Password cannot be empty");
    }
    std::vector<uint8_t> salt(16);
    std::random_device rd;
    for (size_t i = 0; i < salt.size(); i += 4) {
        uint32_t r = rd();
        salt[i] = static_cast<uint8_t>(r & 0xFFU);
        salt[i + 1] = static_cast<uint8_t>((r >> 8) & 0xFFU);
        salt[i + 2] = static_cast<uint8_t>((r >> 16) & 0xFFU);
        salt[i + 3] = static_cast<uint8_t>((r >> 24) & 0xFFU);
    }
    auto [enc_key, mac_key] = detail_sys::derive_wallet_keys_v2(salt, password);
    std::vector<uint8_t> pt(plaintext.begin(), plaintext.end());
    std::vector<uint8_t> ct(pt.size());
    size_t offset = 0;
    uint32_t blk = 0;
    while (offset < pt.size()) {
        auto ks = detail_sys::wallet_ctr_block(enc_key, salt, blk++);
        size_t chunk = std::min<size_t>(32, pt.size() - offset);
        for (size_t j = 0; j < chunk; ++j) {
            ct[offset + j] = static_cast<uint8_t>(pt[offset + j] ^ ks[j]);
        }
        offset += chunk;
    }
    auto tag = detail_sys::wallet_mac_tag(mac_key, salt, ct);
    std::string blob = "V2:" +
        detail_sys::to_hex_lower(salt.data(), salt.size()) + ":" +
        detail_sys::to_hex_lower(ct.data(), ct.size()) + ":" +
        detail_sys::to_hex_lower(tag.data(), tag.size());
    return Result<std::string, std::string>::ok(std::move(blob));
}

inline Result<std::string, std::string> wallet_decrypt_secret(const std::string& blob, const std::string& password) {
    if (password.empty()) {
        return Result<std::string, std::string>::err("ERR_WALLET_EMPTY_PASSWORD: Password cannot be empty");
    }
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= blob.size()) {
        size_t pos = blob.find(':', start);
        if (pos == std::string::npos) {
            parts.push_back(blob.substr(start));
            break;
        }
        parts.push_back(blob.substr(start, pos - start));
        start = pos + 1;
    }
    if (parts.size() != 4 || parts[0] != "V2") {
        return Result<std::string, std::string>::err("ERR_WALLET_CORRUPT: Unsupported encrypted wallet format");
    }
    std::vector<uint8_t> salt, ct, mac_got;
    if (!detail_sys::from_hex_exact(parts[1], salt, 16) ||
        !detail_sys::from_hex_exact(parts[2], ct, 0) ||
        !detail_sys::from_hex_exact(parts[3], mac_got, 32)) {
        return Result<std::string, std::string>::err("ERR_WALLET_CORRUPT: Malformed hex field in encrypted wallet");
    }
    auto [enc_key, mac_key] = detail_sys::derive_wallet_keys_v2(salt, password);
    auto expected_tag = detail_sys::wallet_mac_tag(mac_key, salt, ct);
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) {
        diff = static_cast<uint8_t>(diff | (expected_tag[i] ^ mac_got[i]));
    }
    if (diff != 0) {
        return Result<std::string, std::string>::err("ERR_WALLET_WRONG_PASSWORD: Invalid wallet password or corrupted ciphertext");
    }
    std::string pt(ct.size(), '\0');
    size_t offset = 0;
    uint32_t blk = 0;
    while (offset < ct.size()) {
        auto ks = detail_sys::wallet_ctr_block(enc_key, salt, blk++);
        size_t chunk = std::min<size_t>(32, ct.size() - offset);
        for (size_t j = 0; j < chunk; ++j) {
            pt[offset + j] = static_cast<char>(ct[offset + j] ^ ks[j]);
        }
        offset += chunk;
    }
    return Result<std::string, std::string>::ok(std::move(pt));
}

inline Result<std::string, std::string> upnp_map_port(int64_t port, int64_t lease_secs) {
    if (port < 1 || port > 65535) {
        return Result<std::string, std::string>::err("ERR_UPNP_INVALID_PORT: Port out of range 1..65535");
    }
    if (lease_secs < 0) lease_secs = 0;
    if (auto sim_ip = read_env_var("SHEKELD_SIM_UPNP_IP")) {
        if (!sim_ip->empty()) {
            return Result<std::string, std::string>::ok(*sim_ip);
        }
    }

    detail_sys::ensure_wsa_init();
    sockaddr_in ssdp_addr{};
    ssdp_addr.sin_family = AF_INET;
    ssdp_addr.sin_port = htons(1900);
    if (::inet_pton(AF_INET, "239.255.255.250", &ssdp_addr.sin_addr) != 1) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: Multicast address invalid");
    }

    const char* targets[2] = {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2"
    };
    std::string location_url;
    for (int t = 0; t < 2 && location_url.empty(); ++t) {
        auto udp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (udp == detail_sys::kInvalidSock) continue;
        std::string req =
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 1\r\n"
            "ST: " + std::string(targets[t]) + "\r\n\r\n";
        ::sendto(udp, req.data(), static_cast<int>(req.size()), 0,
                 reinterpret_cast<const sockaddr*>(&ssdp_addr), sizeof(ssdp_addr));
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp, &rfds);
        timeval tv{};
        tv.tv_sec = 1;
        tv.tv_usec = 200000;
#ifdef _WIN32
        int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = ::select(udp + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (rc > 0) {
            char rbuf[4096]{};
            int n = ::recv(udp, rbuf, sizeof(rbuf) - 1, 0);
            if (n > 0) {
                std::string raw(rbuf, static_cast<size_t>(n));
                std::string low = detail_sys::ascii_lower(raw);
                size_t p = low.find("location:");
                if (p != std::string::npos) {
                    size_t vstart = p + 9;
                    size_t vend = raw.find_first_of("\r\n", vstart);
                    location_url = (vend == std::string::npos) ? raw.substr(vstart) : raw.substr(vstart, vend - vstart);
                }
            }
        }
        detail_sys::close_native_sock(udp);
    }
    if (location_url.empty()) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: No UPnP IGD gateway responded to SSDP discovery");
    }

    std::string igd_host, desc_path;
    int64_t igd_port = 80;
    if (!detail_sys::parse_http_url_v4(location_url, igd_host, igd_port, desc_path)) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: Malformed IGD LOCATION header");
    }

    auto desc_conn = net_connect(igd_host, igd_port, 1500);
    if (!desc_conn.is_ok()) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: Could not connect to IGD description endpoint");
    }
    int64_t desc_id = desc_conn.unwrap_ok();
    auto desc_sock = detail_sys::lookup_sock(desc_id);
    std::string get_req = "GET " + desc_path + " HTTP/1.1\r\nHost: " + igd_host + ":" + std::to_string(igd_port) + "\r\nConnection: close\r\n\r\n";
    std::string desc_xml;
    if (desc_sock != detail_sys::kInvalidSock &&
        detail_sys::send_all_sock(desc_sock, reinterpret_cast<const uint8_t*>(get_req.data()), get_req.size())) {
        desc_xml = detail_sys::recv_http_text_until_close(desc_sock, 2000);
    }
    net_close(desc_id);

    std::string service_type;
    std::string control_url;
    const char* svc_candidates[2] = {"WANIPConnection", "WANPPPConnection"};
    std::string lower_xml = detail_sys::ascii_lower(desc_xml);
    for (int sc = 0; sc < 2 && control_url.empty(); ++sc) {
        std::string needle = detail_sys::ascii_lower(svc_candidates[sc]);
        size_t sp = lower_xml.find(needle);
        if (sp == std::string::npos) continue;
        size_t st_open = lower_xml.rfind("<servicetype", sp);
        size_t st_close = lower_xml.find("</servicetype>", sp);
        if (st_open != std::string::npos && st_close != std::string::npos) {
            size_t gt = desc_xml.find('>', st_open);
            if (gt != std::string::npos && gt < st_close) {
                service_type = desc_xml.substr(gt + 1, st_close - gt - 1);
            }
        }
        size_t svc_end = lower_xml.find("</service>", sp);
        size_t cu_pos = lower_xml.find("<controlurl", st_open != std::string::npos ? st_open : sp);
        if (cu_pos != std::string::npos && (svc_end == std::string::npos || cu_pos < svc_end)) {
            control_url = detail_sys::extract_xml_tag_value(desc_xml, "controlURL", cu_pos);
        }
    }
    if (service_type.empty() || control_url.empty()) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: IGD lacks WANIPConnection/WANPPPConnection controlURL");
    }
    if (control_url.front() != '/') {
        size_t last_sl = desc_path.rfind('/');
        std::string base = (last_sl == std::string::npos) ? "/" : desc_path.substr(0, last_sl + 1);
        control_url = base + control_url;
    }

    sockaddr_in igd_sin{};
    if (!detail_sys::resolve_ipv4_endpoint(igd_host, igd_port, igd_sin)) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: Failed resolving IGD host");
    }
    std::string local_ip = detail_sys::query_local_lan_ip_for_target(igd_sin);
    if (local_ip.empty()) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: Failed determining local LAN IP toward gateway");
    }

    auto post_soap = [&](const std::string& action, const std::string& body_xml, std::string& resp_out) -> int {
        auto conn = net_connect(igd_host, igd_port, 1500);
        if (!conn.is_ok()) return 0;
        int64_t cid = conn.unwrap_ok();
        auto cs = detail_sys::lookup_sock(cid);
        std::string hdr =
            "POST " + control_url + " HTTP/1.1\r\n"
            "Host: " + igd_host + ":" + std::to_string(igd_port) + "\r\n"
            "Content-Type: text/xml; charset=\"utf-8\"\r\n"
            "SOAPACTION: \"" + service_type + "#" + action + "\"\r\n"
            "Content-Length: " + std::to_string(body_xml.size()) + "\r\n"
            "Connection: close\r\n\r\n";
        std::string full = hdr + body_xml;
        resp_out.clear();
        if (cs != detail_sys::kInvalidSock &&
            detail_sys::send_all_sock(cs, reinterpret_cast<const uint8_t*>(full.data()), full.size())) {
            resp_out = detail_sys::recv_http_text_until_close(cs, 2000);
        }
        net_close(cid);
        return detail_sys::parse_http_status_code(resp_out);
    };

    std::string add_xml =
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:AddPortMapping xmlns:u=\"" + service_type + "\">"
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>" + std::to_string(port) + "</NewExternalPort>"
        "<NewProtocol>TCP</NewProtocol>"
        "<NewInternalPort>" + std::to_string(port) + "</NewInternalPort>"
        "<NewInternalClient>" + local_ip + "</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>ShekelChain</NewPortMappingDescription>"
        "<NewLeaseDuration>" + std::to_string(lease_secs) + "</NewLeaseDuration>"
        "</u:AddPortMapping></s:Body></s:Envelope>";
    std::string add_resp;
    int add_status = post_soap("AddPortMapping", add_xml, add_resp);
    if (add_status != 200) {
        return Result<std::string, std::string>::err("ERR_UPNP_UNAVAILABLE: AddPortMapping rejected with HTTP " + std::to_string(add_status));
    }

    std::string ip_xml =
        "<?xml version=\"1.0\"?>"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:GetExternalIPAddress xmlns:u=\"" + service_type + "\">"
        "</u:GetExternalIPAddress></s:Body></s:Envelope>";
    std::string ip_resp;
    int ip_status = post_soap("GetExternalIPAddress", ip_xml, ip_resp);
    if (ip_status == 200) {
        std::string ext_ip = detail_sys::extract_xml_tag_value(ip_resp, "NewExternalIPAddress");
        if (!ext_ip.empty()) {
            return Result<std::string, std::string>::ok(std::move(ext_ip));
        }
    }
    return Result<std::string, std::string>::ok(std::move(local_ip));
}

inline Result<std::string, std::string> http_read_request_path(int64_t sock_id, int64_t timeout_ms) {
    auto s = detail_sys::lookup_sock(sock_id);
    if (s == detail_sys::kInvalidSock) return Result<std::string, std::string>::err("ERR_HTTP_INVALID_HANDLE");
    std::string raw;
    raw.reserve(1024);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<int64_t>(50, timeout_ms));
    char buf[1024];
    while (raw.size() < 4096) {
        if (raw.find("\r\n\r\n") != std::string::npos || raw.find("\n\n") != std::string::npos) break;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(rem_ms / 1000);
        tv.tv_usec = static_cast<long>((rem_ms % 1000) * 1000);
#ifdef _WIN32
        int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = ::select(s + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (rc <= 0) break;
#ifdef _WIN32
        int n = ::recv(s, buf, sizeof(buf), 0);
#else
        ssize_t n = ::recv(s, buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    size_t line_end = raw.find_first_of("\r\n");
    std::string first_line = (line_end == std::string::npos) ? raw : raw.substr(0, line_end);
    size_t sp1 = first_line.find(' ');
    if (sp1 == std::string::npos) {
        return Result<std::string, std::string>::err("ERR_HTTP_MALFORMED: Missing request target");
    }
    size_t p_start = first_line.find_first_not_of(' ', sp1 + 1);
    if (p_start == std::string::npos) {
        return Result<std::string, std::string>::err("ERR_HTTP_MALFORMED: Missing path");
    }
    size_t p_end = first_line.find(' ', p_start);
    std::string path = (p_end == std::string::npos) ? first_line.substr(p_start) : first_line.substr(p_start, p_end - p_start);
    size_t q = path.find('?');
    if (q != std::string::npos) path.resize(q);
    return Result<std::string, std::string>::ok(std::move(path));
}

inline Result<std::vector<std::string>, std::string> http_read_request_full(int64_t sock_id, int64_t timeout_ms) {
    auto s = detail_sys::lookup_sock(sock_id);
    if (s == detail_sys::kInvalidSock) {
        return Result<std::vector<std::string>, std::string>::err("ERR_HTTP_INVALID_HANDLE");
    }
    std::string raw;
    raw.reserve(2048);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<int64_t>(50, timeout_ms));
    char buf[2048];
    size_t hdr_end = std::string::npos;
    size_t sep_len = 0;

    auto find_hdr_end = [&]() {
        size_t p_crlf = raw.find("\r\n\r\n");
        size_t p_lf = raw.find("\n\n");
        if (p_crlf != std::string::npos && (p_lf == std::string::npos || p_crlf < p_lf)) {
            hdr_end = p_crlf;
            sep_len = 4;
            return true;
        }
        if (p_lf != std::string::npos) {
            hdr_end = p_lf;
            sep_len = 2;
            return true;
        }
        return false;
    };

    while (raw.size() < 16384 && !find_hdr_end()) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(rem_ms / 1000);
        tv.tv_usec = static_cast<long>((rem_ms % 1000) * 1000);
#ifdef _WIN32
        int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = ::select(s + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (rc <= 0) break;
#ifdef _WIN32
        int n = ::recv(s, buf, sizeof(buf), 0);
#else
        ssize_t n = ::recv(s, buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }

    if (raw.empty()) {
        return Result<std::vector<std::string>, std::string>::err("ERR_HTTP_EMPTY_REQUEST");
    }
    if (hdr_end == std::string::npos) {
        hdr_end = raw.size();
        sep_len = 0;
    }

    std::string hdr_block = raw.substr(0, hdr_end);
    size_t line_end = hdr_block.find_first_of("\r\n");
    std::string first_line = (line_end == std::string::npos) ? hdr_block : hdr_block.substr(0, line_end);
    size_t sp1 = first_line.find(' ');
    if (sp1 == std::string::npos) {
        return Result<std::vector<std::string>, std::string>::err("ERR_HTTP_MALFORMED: Missing request method");
    }
    std::string method = first_line.substr(0, sp1);
    for (char& ch : method) {
        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
    }
    size_t p_start = first_line.find_first_not_of(' ', sp1 + 1);
    if (p_start == std::string::npos) {
        return Result<std::vector<std::string>, std::string>::err("ERR_HTTP_MALFORMED: Missing path");
    }
    size_t p_end = first_line.find(' ', p_start);
    std::string target = (p_end == std::string::npos) ? first_line.substr(p_start) : first_line.substr(p_start, p_end - p_start);
    std::string path = target;
    std::string query;
    size_t q = target.find('?');
    if (q != std::string::npos) {
        path = target.substr(0, q);
        query = target.substr(q + 1);
    }

    std::string x_token;
    int64_t content_len = 0;
    size_t pos = (line_end == std::string::npos) ? hdr_block.size() : (line_end + 1);
    while (pos < hdr_block.size()) {
        size_t next_nl = hdr_block.find('\n', pos);
        std::string hline = (next_nl == std::string::npos) ? hdr_block.substr(pos) : hdr_block.substr(pos, next_nl - pos);
        pos = (next_nl == std::string::npos) ? hdr_block.size() : (next_nl + 1);
        while (!hline.empty() && hline.back() == '\r') hline.pop_back();
        if (hline.empty()) continue;
        size_t colon = hline.find(':');
        if (colon == std::string::npos) continue;
        std::string hname = detail_sys::ascii_lower(hline.substr(0, colon));
        while (!hname.empty() && (hname.back() == ' ' || hname.back() == '\t')) hname.pop_back();
        size_t vstart = hline.find_first_not_of(" \t", colon + 1);
        std::string hval = (vstart == std::string::npos) ? "" : hline.substr(vstart);
        if (hname == "x-shekel-token") {
            x_token = hval;
        } else if (hname == "content-length") {
            char* endp = nullptr;
            long long cl = std::strtoll(hval.c_str(), &endp, 10);
            if (endp != hval.c_str() && cl > 0) {
                content_len = std::min<int64_t>(static_cast<int64_t>(cl), 65536);
            }
        }
    }

    std::string body = (hdr_end + sep_len <= raw.size()) ? raw.substr(hdr_end + sep_len) : "";
    while (static_cast<int64_t>(body.size()) < content_len) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(rem_ms / 1000);
        tv.tv_usec = static_cast<long>((rem_ms % 1000) * 1000);
#ifdef _WIN32
        int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
        int rc = ::select(s + 1, &rfds, nullptr, nullptr, &tv);
#endif
        if (rc <= 0) break;
#ifdef _WIN32
        int n = ::recv(s, buf, sizeof(buf), 0);
#else
        ssize_t n = ::recv(s, buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        body.append(buf, static_cast<size_t>(n));
    }
    if (content_len > 0 && static_cast<int64_t>(body.size()) > content_len) {
        body.resize(static_cast<size_t>(content_len));
    }

    std::vector<std::string> out;
    out.push_back(std::move(method));
    out.push_back(std::move(path));
    out.push_back(std::move(query));
    out.push_back(std::move(x_token));
    out.push_back(std::move(body));
    return Result<std::vector<std::string>, std::string>::ok(std::move(out));
}

inline Result<int64_t, std::string> http_send_response(
    int64_t sock_id,
    int64_t status_code,
    const std::string& content_type,
    const std::string& body
) {
    auto s = detail_sys::lookup_sock(sock_id);
    if (s == detail_sys::kInvalidSock) return Result<int64_t, std::string>::err("ERR_HTTP_INVALID_HANDLE");
    std::string reason = "OK";
    if (status_code == 204) reason = "No Content";
    else if (status_code == 400) reason = "Bad Request";
    else if (status_code == 401) reason = "Unauthorized";
    else if (status_code == 403) reason = "Forbidden";
    else if (status_code == 404) reason = "Not Found";
    else if (status_code == 405) reason = "Method Not Allowed";
    else if (status_code == 500) reason = "Internal Server Error";
    std::string hdr =
        "HTTP/1.1 " + std::to_string(status_code) + " " + reason + "\r\n"
        "Content-Type: " + content_type + "\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Headers: Content-Type, X-Shekel-Token\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n\r\n";
    if (!detail_sys::send_all_sock(s, reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size()) ||
        (!body.empty() && !detail_sys::send_all_sock(s, reinterpret_cast<const uint8_t*>(body.data()), body.size()))) {
        return Result<int64_t, std::string>::err("ERR_HTTP_SEND_FAILED");
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(hdr.size() + body.size()));
}

inline Result<std::string, std::string> stun_discover_endpoint(const std::string& stun_host, int64_t stun_port) {
    if (auto sim = read_env_var("SHEKELD_SIM_STUN_ADDR")) {
        if (!sim->empty()) {
            return Result<std::string, std::string>::ok(*sim);
        }
    }
    if (stun_host.empty() || stun_port < 1 || stun_port > 65535) {
        return Result<std::string, std::string>::err("ERR_STUN_INVALID_TARGET: Expected valid STUN host and port");
    }
    detail_sys::ensure_wsa_init();
    sockaddr_in srv{};
    if (!detail_sys::resolve_ipv4_endpoint(stun_host, stun_port, srv)) {
        return Result<std::string, std::string>::err("ERR_STUN_RESOLVE: Failed resolving STUN server " + stun_host);
    }
    auto udp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == detail_sys::kInvalidSock) {
        return Result<std::string, std::string>::err("ERR_STUN_SOCKET: Failed allocating UDP socket");
    }
    uint8_t req[20]{};
    req[0] = 0x00; req[1] = 0x01; // Binding Request
    req[2] = 0x00; req[3] = 0x00; // Message Length = 0
    req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42; // RFC 5389 Magic Cookie
    std::random_device rd;
    for (int i = 8; i < 20; i += 4) {
        uint32_t r = rd();
        req[i] = static_cast<uint8_t>(r & 0xFFU);
        req[i + 1] = static_cast<uint8_t>((r >> 8) & 0xFFU);
        req[i + 2] = static_cast<uint8_t>((r >> 16) & 0xFFU);
        req[i + 3] = static_cast<uint8_t>((r >> 24) & 0xFFU);
    }
    if (::sendto(udp, reinterpret_cast<const char*>(req), sizeof(req), 0,
                 reinterpret_cast<const sockaddr*>(&srv), sizeof(srv)) < 0) {
        detail_sys::close_native_sock(udp);
        return Result<std::string, std::string>::err("ERR_STUN_SEND: UDP sendto failed");
    }
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(udp, &rfds);
    timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 500000;
#ifdef _WIN32
    int rc = ::select(0, &rfds, nullptr, nullptr, &tv);
#else
    int rc = ::select(udp + 1, &rfds, nullptr, nullptr, &tv);
#endif
    if (rc <= 0) {
        detail_sys::close_native_sock(udp);
        return Result<std::string, std::string>::err("ERR_STUN_TIMEOUT: No response from " + stun_host);
    }
    uint8_t resp[1024]{};
#ifdef _WIN32
    int n = ::recv(udp, reinterpret_cast<char*>(resp), sizeof(resp), 0);
#else
    ssize_t n = ::recv(udp, resp, sizeof(resp), 0);
#endif
    detail_sys::close_native_sock(udp);
    if (n < 20) {
        return Result<std::string, std::string>::err("ERR_STUN_MALFORMED: Truncated STUN packet");
    }
    uint16_t msg_type = static_cast<uint16_t>((resp[0] << 8) | resp[1]);
    uint16_t msg_len = static_cast<uint16_t>((resp[2] << 8) | resp[3]);
    if (msg_type != 0x0101U || std::memcmp(resp + 4, req + 4, 16) != 0) {
        return Result<std::string, std::string>::err("ERR_STUN_MALFORMED: Invalid STUN response header or txid");
    }
    size_t end_off = std::min<size_t>(static_cast<size_t>(n), 20U + static_cast<size_t>(msg_len));
    size_t off = 20;
    std::string xor_ep;
    std::string mapped_ep;
    while (off + 4 <= end_off) {
        uint16_t atype = static_cast<uint16_t>((resp[off] << 8) | resp[off + 1]);
        uint16_t alen = static_cast<uint16_t>((resp[off + 2] << 8) | resp[off + 3]);
        off += 4;
        if (off + alen > end_off) break;
        if (atype == 0x0020U && alen >= 8 && resp[off + 1] == 0x01U) {
            uint16_t xport = static_cast<uint16_t>(((resp[off + 2] << 8) | resp[off + 3]) ^ 0x2112U);
            uint8_t a = resp[off + 4] ^ 0x21U;
            uint8_t b = resp[off + 5] ^ 0x12U;
            uint8_t c = resp[off + 6] ^ 0xA4U;
            uint8_t d = resp[off + 7] ^ 0x42U;
            xor_ep = std::to_string(a) + "." + std::to_string(b) + "." +
                     std::to_string(c) + "." + std::to_string(d) + ":" + std::to_string(xport);
        } else if (atype == 0x0001U && alen >= 8 && resp[off + 1] == 0x01U) {
            uint16_t mport = static_cast<uint16_t>((resp[off + 2] << 8) | resp[off + 3]);
            mapped_ep = std::to_string(resp[off + 4]) + "." + std::to_string(resp[off + 5]) + "." +
                        std::to_string(resp[off + 6]) + "." + std::to_string(resp[off + 7]) + ":" + std::to_string(mport);
        }
        off += (static_cast<size_t>(alen) + 3U) & ~size_t(3);
    }
    if (!xor_ep.empty()) return Result<std::string, std::string>::ok(std::move(xor_ep));
    if (!mapped_ep.empty()) return Result<std::string, std::string>::ok(std::move(mapped_ep));
    return Result<std::string, std::string>::err("ERR_STUN_NO_ADDRESS: IPv4 mapped attribute absent");
}

inline Result<std::string, std::string> read_static_web_file(const std::string& base_dir, const std::string& req_path) {
    if (base_dir.empty()) {
        return Result<std::string, std::string>::err("ERR_WEB_NO_DIR");
    }
    std::string rel = (req_path.empty() || req_path == "/") ? "/index.html" : req_path;
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    if (rel.empty()) rel = "index.html";
    if (rel.find("..") != std::string::npos ||
        rel.find('\\') != std::string::npos ||
        rel.find(':') != std::string::npos ||
        rel.find('\0') != std::string::npos) {
        return Result<std::string, std::string>::err("ERR_WEB_FORBIDDEN_PATH: Invalid relative path");
    }
    std::error_code ec;
    std::filesystem::path full = std::filesystem::path(base_dir) / std::filesystem::path(rel);
    if (!std::filesystem::exists(full, ec) || !std::filesystem::is_regular_file(full, ec)) {
        return Result<std::string, std::string>::err("ERR_WEB_NOT_FOUND: " + rel);
    }
    return read_file(full.string());
}

inline Result<int64_t, std::string> log_append_record(const std::string& path, const std::string& payload) {
    assert_not_shabbat("log_append_record");
    if (payload.size() > 16U * 1024U * 1024U) {
        return Result<int64_t, std::string>::err("ERR_LOG_RECORD_LIMIT");
    }
    std::ofstream ofs(path, std::ios::binary | std::ios::app);
    if (!ofs.is_open()) {
        return Result<int64_t, std::string>::err("ERR_IO_OPEN_APPEND: " + path);
    }
    uint32_t len = static_cast<uint32_t>(payload.size());
    uint8_t hdr[4] = {
        static_cast<uint8_t>((len >> 24) & 0xFFU),
        static_cast<uint8_t>((len >> 16) & 0xFFU),
        static_cast<uint8_t>((len >> 8) & 0xFFU),
        static_cast<uint8_t>(len & 0xFFU)
    };
    ofs.write(reinterpret_cast<const char*>(hdr), 4);
    if (!payload.empty()) {
        ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }
    ofs.flush();
    if (!ofs) {
        return Result<int64_t, std::string>::err("ERR_IO_APPEND_FAILED: " + path);
    }
    return Result<int64_t, std::string>::ok(static_cast<int64_t>(4 + payload.size()));
}

inline Result<std::vector<std::string>, std::string> log_read_records(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        return Result<std::vector<std::string>, std::string>::err("ERR_IO_OPEN_FAILED: " + path);
    }
    std::vector<std::string> records;
    while (true) {
        uint8_t hdr[4]{};
        ifs.read(reinterpret_cast<char*>(hdr), 4);
        if (ifs.gcount() < 4) break;
        uint32_t len = detail_sys::load_be32_u8(hdr);
        if (len > 16U * 1024U * 1024U) break;
        std::string rec(len, '\0');
        if (len > 0) {
            ifs.read(rec.data(), static_cast<std::streamsize>(len));
            if (static_cast<uint32_t>(ifs.gcount()) < len) break;
        }
        records.push_back(std::move(rec));
    }
    return Result<std::vector<std::string>, std::string>::ok(std::move(records));
}

inline Result<std::vector<std::string>, std::string> dns_resolve_seeds(const std::string& host, int64_t default_port) {
    if (auto sim = read_env_var("SHEKELD_SIM_DNS_SEEDS")) {
        if (!sim->empty()) {
            std::vector<std::string> out;
            size_t st = 0;
            while (st <= sim->size()) {
                size_t comma = sim->find(',', st);
                std::string tok = (comma == std::string::npos) ? sim->substr(st) : sim->substr(st, comma - st);
                while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.erase(tok.begin());
                while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t' || tok.back() == '\r' || tok.back() == '\n')) tok.pop_back();
                if (!tok.empty()) out.push_back(std::move(tok));
                if (comma == std::string::npos) break;
                st = comma + 1;
            }
            if (!out.empty()) return Result<std::vector<std::string>, std::string>::ok(std::move(out));
        }
    }
    std::string h = host;
    while (!h.empty() && (h.front() == ' ' || h.front() == '\t')) h.erase(h.begin());
    while (!h.empty() && (h.back() == ' ' || h.back() == '\t' || h.back() == '\r' || h.back() == '\n')) h.pop_back();
    if (h.empty()) {
        return Result<std::vector<std::string>, std::string>::err("ERR_DNS_SEED_EMPTY_HOST");
    }
    int64_t p = (default_port >= 1 && default_port <= 65535) ? default_port : 6130;
    detail_sys::ensure_wsa_init();
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(h.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        if (res != nullptr) ::freeaddrinfo(res);
        return Result<std::vector<std::string>, std::string>::err("ERR_DNS_SEED_RESOLVE: " + h);
    }
    std::vector<std::string> endpoints;
    for (addrinfo* cur = res; cur != nullptr && endpoints.size() < 16; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET && cur->ai_addr != nullptr &&
            cur->ai_addrlen >= static_cast<decltype(cur->ai_addrlen)>(sizeof(sockaddr_in))) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(cur->ai_addr);
            char ipbuf[64]{};
            if (::inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) {
                std::string ep = std::string(ipbuf) + ":" + std::to_string(p);
                if (std::find(endpoints.begin(), endpoints.end(), ep) == endpoints.end()) {
                    endpoints.push_back(std::move(ep));
                }
            }
        }
    }
    ::freeaddrinfo(res);
    if (endpoints.empty()) {
        return Result<std::vector<std::string>, std::string>::err("ERR_DNS_SEED_NO_RECORDS: " + h);
    }
    return Result<std::vector<std::string>, std::string>::ok(std::move(endpoints));
}

inline Result<std::string, std::string> fetch_seed_manifest(const std::string& url) {
    if (auto sim = read_env_var("SHEKELD_SIM_SEED_MANIFEST")) {
        if (!sim->empty()) {
            return Result<std::string, std::string>::ok(*sim);
        }
    }
    std::string u = url;
    while (!u.empty() && (u.front() == ' ' || u.front() == '\t')) u.erase(u.begin());
    while (!u.empty() && (u.back() == ' ' || u.back() == '\t' || u.back() == '\r' || u.back() == '\n')) u.pop_back();
    if (u.size() >= 7 && detail_sys::ascii_lower(u.substr(0, 7)) == "http://") {
        std::string host, path;
        int64_t port = 80;
        if (!detail_sys::parse_http_url_v4(u, host, port, path)) {
            return Result<std::string, std::string>::err("ERR_SEED_URL_MALFORMED: " + u);
        }
        auto conn = net_connect(host, port, 1500);
        if (!conn.is_ok()) {
            return Result<std::string, std::string>::err("ERR_SEED_CONNECT: " + conn.unwrap_err());
        }
        int64_t cid = conn.unwrap_ok();
        auto cs = detail_sys::lookup_sock(cid);
        std::string req =
            "GET " + path + " HTTP/1.1\r\n"
            "Host: " + host + ":" + std::to_string(port) + "\r\n"
            "User-Agent: ShekelChain/2.2\r\n"
            "Connection: close\r\n\r\n";
        std::string resp;
        if (cs != detail_sys::kInvalidSock &&
            detail_sys::send_all_sock(cs, reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
            resp = detail_sys::recv_http_text_until_close(cs, 2000, 65536);
        }
        net_close(cid);
        int code = detail_sys::parse_http_status_code(resp);
        if (code != 200) {
            return Result<std::string, std::string>::err("ERR_SEED_HTTP_STATUS: HTTP " + std::to_string(code));
        }
        size_t p_crlf = resp.find("\r\n\r\n");
        size_t p_lf = resp.find("\n\n");
        if (p_crlf != std::string::npos && (p_lf == std::string::npos || p_crlf < p_lf)) {
            return Result<std::string, std::string>::ok(resp.substr(p_crlf + 4));
        }
        if (p_lf != std::string::npos) {
            return Result<std::string, std::string>::ok(resp.substr(p_lf + 2));
        }
        return Result<std::string, std::string>::err("ERR_SEED_HTTP_BODY: Malformed HTTP response");
    }
    if (u.size() >= 8 && detail_sys::ascii_lower(u.substr(0, 8)) == "https://") {
#ifdef _WIN32
        std::string rest = u.substr(8);
        size_t slash = rest.find('/');
        std::string authority = (slash == std::string::npos) ? rest : rest.substr(0, slash);
        std::string path = (slash == std::string::npos) ? "/" : rest.substr(slash);
        if (authority.empty()) {
            return Result<std::string, std::string>::err("ERR_SEED_URL_MALFORMED: Empty HTTPS host");
        }
        std::string host = authority;
        INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
        size_t colon = authority.rfind(':');
        if (colon != std::string::npos) {
            host = authority.substr(0, colon);
            std::string pstr = authority.substr(colon + 1);
            char* endp = nullptr;
            long long pv = std::strtoll(pstr.c_str(), &endp, 10);
            if (endp == pstr.c_str() || *endp != '\0' || pv < 1 || pv > 65535) {
                return Result<std::string, std::string>::err("ERR_SEED_URL_MALFORMED: Invalid HTTPS port");
            }
            port = static_cast<INTERNET_PORT>(pv);
        }
        auto to_wide = [](const std::string& s) -> std::wstring {
            if (s.empty()) return std::wstring();
            int wlen = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
            if (wlen <= 0) return std::wstring();
            std::wstring w(static_cast<size_t>(wlen), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), wlen);
            return w;
        };
        std::wstring whost = to_wide(host);
        std::wstring wpath = to_wide(path);
        HINTERNET hSession = WinHttpOpen(
            L"ShekelChain/2.2",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0
        );
        if (!hSession) {
            return Result<std::string, std::string>::err("ERR_SEED_HTTPS_OPEN");
        }
        WinHttpSetTimeouts(hSession, 2000, 2000, 2000, 2500);
        HINTERNET hConnect = WinHttpConnect(hSession, whost.c_str(), port, 0);
        if (!hConnect) {
            WinHttpCloseHandle(hSession);
            return Result<std::string, std::string>::err("ERR_SEED_HTTPS_CONNECT: " + host);
        }
        HINTERNET hRequest = WinHttpOpenRequest(
            hConnect,
            L"GET",
            wpath.c_str(),
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            WINHTTP_FLAG_SECURE
        );
        if (!hRequest) {
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return Result<std::string, std::string>::err("ERR_SEED_HTTPS_REQ");
        }
        BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        if (ok) ok = WinHttpReceiveResponse(hRequest, nullptr);
        if (!ok) {
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return Result<std::string, std::string>::err("ERR_SEED_HTTPS_FETCH: " + host);
        }
        DWORD status_code = 0;
        DWORD status_sz = sizeof(status_code);
        if (!WinHttpQueryHeaders(
                hRequest,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status_code,
                &status_sz,
                WINHTTP_NO_HEADER_INDEX
            ) || status_code != 200) {
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return Result<std::string, std::string>::err("ERR_SEED_HTTP_STATUS: HTTP " + std::to_string(status_code));
        }
        std::string body;
        while (body.size() < 65536) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
            DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(65536 - body.size()));
            size_t old_sz = body.size();
            body.resize(old_sz + to_read);
            DWORD got = 0;
            if (!WinHttpReadData(hRequest, body.data() + old_sz, to_read, &got) || got == 0) {
                body.resize(old_sz);
                break;
            }
            body.resize(old_sz + got);
        }
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return Result<std::string, std::string>::ok(std::move(body));
#else
        return Result<std::string, std::string>::err("ERR_SEED_HTTPS_UNSUPPORTED");
#endif
    }
    return Result<std::string, std::string>::err("ERR_SEED_URL_SCHEME: Expected http:// or https://");
}

inline std::string dashboard_html() {
    return R"DASHBOARD(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>shekeld(8) // ShekelChain Telemetry</title>
<style>
:root{--bg:#080908;--cell:#0d0f0d;--line:#2b302b;--line2:#464e44;--fg:#d5d9d0;--dim:#788276;--amber:#e5a93c;--green:#86c96c;--red:#d96b52;}
*{box-sizing:border-box;border-radius:0!important;font-family:"Cascadia Mono","Consolas","Liberation Mono",monospace;font-variant-numeric:tabular-nums;}
body{margin:0;padding:12px;background:var(--bg);color:var(--fg);font-size:12px;line-height:1.35;}
.wrap{max-width:1280px;margin:0 auto;border:1px solid var(--line2);background:var(--cell);}
.topbar{display:flex;justify-content:space-between;align-items:center;padding:8px 10px;border-bottom:1px solid var(--line2);background:#121512;gap:8px;flex-wrap:wrap;}
.title{font-weight:bold;letter-spacing:0.06em;color:var(--amber);}
.meta{display:flex;gap:8px;align-items:center;flex-wrap:wrap;}
.tag{border:1px solid var(--line2);padding:2px 7px;background:var(--bg);color:var(--fg);}
.tag.ok{border-color:var(--green);color:var(--green);}
.tag.warn{border-color:var(--amber);color:var(--amber);}
.tag.err{border-color:var(--red);color:var(--red);}
a.btn,button{background:var(--bg);color:var(--amber);border:1px solid var(--amber);padding:2px 8px;font-size:11px;cursor:pointer;text-decoration:none;text-transform:uppercase;}
a.btn:hover,button:hover{background:var(--amber);color:#080908;}
.matrix{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border-bottom:1px solid var(--line2);}
@media(max-width:860px){.matrix{grid-template-columns:repeat(2,minmax(0,1fr));}}
.kv{padding:8px 10px;border-right:1px solid var(--line);border-bottom:1px solid var(--line);}
.kv:nth-child(4n){border-right:none;}
.k{color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:0.08em;}
.v{margin-top:3px;font-size:15px;font-weight:bold;color:var(--fg);word-break:break-all;}
.v.hi{color:var(--amber);}
.blk{border-bottom:1px solid var(--line2);padding:8px 10px;}
.blk:last-child{border-bottom:none;}
.hd{font-size:11px;font-weight:bold;color:var(--dim);letter-spacing:0.08em;text-transform:uppercase;margin-bottom:6px;}
.hd b{color:var(--amber);}
.inv{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:4px;}
code{background:var(--bg);border:1px solid var(--line2);padding:4px 7px;color:var(--green);word-break:break-all;flex:1;font-size:11px;}
table{width:100%;border-collapse:collapse;border:1px solid var(--line);}
th,td{text-align:left;padding:4px 7px;border-bottom:1px solid var(--line);border-right:1px solid var(--line);font-size:11px;word-break:break-all;}
th:last-child,td:last-child{border-right:none;}
th{background:#121512;color:var(--dim);font-weight:normal;text-transform:uppercase;font-size:10px;}
tbody tr:nth-child(even){background:#0a0c0a;}
.empty{color:var(--dim);}
.logbox{background:#060706;border:1px solid var(--line);padding:6px 8px;max-height:140px;overflow-y:auto;font-size:11px;color:var(--dim);}
.logbox div{white-space:pre-wrap;word-break:break-all;}
.logbox .ts{color:var(--amber);}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="title">SHEKELD(8) // SHEKELCHAIN LAYER-1 NODE TELEMETRY</div>
    <div class="meta">
      <span id="netBadge" class="tag">NET: --</span>
      <span id="shabbatBadge" class="tag">SHABBAT: --</span>
      <span id="pollBadge" class="tag ok">POLL: 1500ms</span>
      <button id="pauseBtn" type="button" onclick="togglePoll()">[PAUSE]</button>
      <a class="btn" href="/api/status" target="_blank">[RAW JSON]</a>
    </div>
  </div>
  <div class="matrix">
    <div class="kv"><div class="k">CHAIN_HEIGHT</div><div id="heightVal" class="v hi">--</div></div>
    <div class="kv"><div class="k">FINALIZED_BLOCKS</div><div id="finalVal" class="v">--</div></div>
    <div class="kv"><div class="k">MINYAN_QUORUM</div><div id="minyanVal" class="v">--</div></div>
    <div class="kv"><div class="k">MEMPOOL / QUARANTINE</div><div id="memVal" class="v">--</div></div>
    <div class="kv"><div class="k">VALIDATOR_BALANCE</div><div id="balVal" class="v hi">--</div></div>
    <div class="kv"><div class="k">MINER_HASHRATE</div><div id="hashVal" class="v">--</div></div>
    <div class="kv"><div class="k">HOST_CPU / TEMP</div><div id="telVal" class="v">--</div></div>
    <div class="kv"><div class="k">TIP_DIGEST</div><div id="tipVal" class="v" style="font-size:11px;">--</div></div>
  </div>
  <div class="blk">
    <div class="hd"><b>[01]</b> VALIDATOR &amp; PEER INVITE</div>
    <div>ADDR=<span id="addrVal">--</span></div>
    <div class="inv">
      <code id="inviteVal">--</code>
      <button id="copyBtn" type="button" onclick="copyInvite()">[COPY INVITE]</button>
    </div>
  </div>
  <div class="blk">
    <div class="hd"><b>[02]</b> PEER LINKS</div>
    <table><thead><tr><th>ENDPOINT</th><th>PEER_ADDR</th><th>PORT</th><th>RTT_MS</th><th>SCORE</th></tr></thead><tbody id="peersBody"><tr><td colspan="5" class="empty">-- waiting for telemetry --</td></tr></tbody></table>
  </div>
  <div class="blk">
    <div class="hd"><b>[03]</b> BLOCK STREAM (LATEST 10)</div>
    <table><thead><tr><th>H</th><th>HASH</th><th>VALIDATOR</th><th>TXS</th><th>SCORE</th><th>FINALITY</th></tr></thead><tbody id="blocksBody"><tr><td colspan="6" class="empty">-- waiting for telemetry --</td></tr></tbody></table>
  </div>
  <div class="blk">
    <div class="hd"><b>[04]</b> MEMPOOL QUEUE</div>
    <table><thead><tr><th>TX_ID</th><th>TYPE</th><th>BID_AGR</th><th>MIN_AGR</th><th>CHUTZPAH_AGR</th></tr></thead><tbody id="memBody"><tr><td colspan="5" class="empty">-- mempool empty --</td></tr></tbody></table>
  </div>
  <div class="blk">
    <div class="hd"><b>[05]</b> LIVE DAEMON EVENT STREAM</div>
    <div id="logBox" class="logbox"><div>-- telemetry initialized --</div></div>
  </div>
</div>
<script>
let paused=false,lastH=null,lastP=null,lastS=null;
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
function pushLog(msg){
  const box=document.getElementById('logBox');
  const d=new Date().toISOString().slice(11,19);
  const el=document.createElement('div');
  el.innerHTML='<span class="ts">['+d+']</span> '+esc(msg);
  box.prepend(el);
  while(box.children.length>14)box.removeChild(box.lastChild);
}
function togglePoll(){
  paused=!paused;
  document.getElementById('pauseBtn').textContent=paused?'[RESUME]':'[PAUSE]';
  const pb=document.getElementById('pollBadge');
  pb.textContent=paused?'POLL: PAUSED':'POLL: 1500ms';
  pb.className='tag '+(paused?'warn':'ok');
}
function copyInvite(){
  const t=document.getElementById('inviteVal').textContent;
  if(navigator.clipboard)navigator.clipboard.writeText(t);
  const b=document.getElementById('copyBtn');
  b.textContent='[COPIED]';
  setTimeout(()=>{b.textContent='[COPY INVITE]';},1200);
}
async function refresh(){
  if(paused)return;
  try{
    const r=await fetch('/api/status',{cache:'no-store'});
    if(!r.ok)return;
    const d=await r.json();
    document.getElementById('netBadge').textContent='NET: '+d.network_id;
    const sb=document.getElementById('shabbatBadge');
    sb.textContent='SHABBAT('+d.shabbat_mode+'): '+(d.shabbat_active?'FROZEN':'ACTIVE');
    sb.className='tag '+(d.shabbat_active?'warn':'ok');
    document.getElementById('heightVal').textContent=d.height;
    document.getElementById('finalVal').textContent=d.finalized_blocks;
    document.getElementById('minyanVal').textContent=d.minyan_connected+'/'+d.minyan_size;
    document.getElementById('memVal').textContent=d.mempool_count+' / '+d.quarantine_count;
    document.getElementById('balVal').textContent=d.validator_balance_fmt;
    document.getElementById('hashVal').textContent=d.hashrate_hps+' H/s ('+d.blocks_mined+' blks)';
    document.getElementById('telVal').textContent=(d.cpu_load_tenths/10).toFixed(1)+'% / '+(d.cpu_temp_tenths/10).toFixed(1)+' C';
    document.getElementById('tipVal').textContent=d.tip_hash;
    document.getElementById('addrVal').textContent=d.validator_addr;
    document.getElementById('inviteVal').textContent=d.invite_code;
    if(lastH!==d.height||lastP!==d.minyan_connected||lastS!==d.shabbat_active){
      pushLog('height='+d.height+' finalized='+d.finalized_blocks+' minyan='+d.minyan_connected+'/'+d.minyan_size+' mempool='+d.mempool_count+' shabbat='+d.shabbat_active);
      lastH=d.height;lastP=d.minyan_connected;lastS=d.shabbat_active;
    }
    const pb=document.getElementById('peersBody');
    pb.innerHTML=d.peers.length?d.peers.map(p=>'<tr><td>'+esc(p.endpoint)+'</td><td>'+esc(p.addr)+'</td><td>'+esc(p.height)+'</td><td>'+p.rtt_ms+'</td><td>'+p.score+'</td></tr>').join(''):'<tr><td colspan="5" class="empty">-- no active peer links --</td></tr>';
    const bb=document.getElementById('blocksBody');
    bb.innerHTML=d.recent_blocks.length?d.recent_blocks.map(b=>'<tr><td>'+b.height+'</td><td>'+esc(b.hash)+'</td><td>'+esc(b.validator)+'</td><td>'+b.tx_count+'</td><td>'+b.score+'</td><td>'+(b.finalized?'FINALIZED':'TENTATIVE')+'</td></tr>').join(''):'<tr><td colspan="6" class="empty">-- no blocks --</td></tr>';
    const mb=document.getElementById('memBody');
    mb.innerHTML=d.mempool.length?d.mempool.map(m=>'<tr><td>'+esc(m.tx_id)+'</td><td>'+esc(m.tx_type)+'</td><td>'+m.initial_fee_bid+'</td><td>'+m.min_fee+'</td><td>'+m.chutzpah_ceiling+'</td></tr>').join(''):'<tr><td colspan="5" class="empty">-- mempool empty --</td></tr>';
  }catch(_){
    const pb=document.getElementById('pollBadge');
    pb.textContent='POLL: DISCONNECTED';
    pb.className='tag err';
  }
}
refresh();
setInterval(refresh,1500);
</script>
</body>
</html>)DASHBOARD";
}

} // namespace beit_knesset
