#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr std::array<uint64_t, 80> kRoundConstants = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
    0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
    0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
    0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
    0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
    0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
    0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
    0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
    0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
    0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
    0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

constexpr std::array<uint64_t, 8> kInitialHash = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

constexpr uint64_t kSpaceSize = 1ULL << 58;

uint64_t RotateRight(uint64_t value, unsigned bits) {
  return (value >> bits) | (value << (64 - bits));
}

uint32_t ReadHex32(const std::string& value) {
  uint32_t word = 0;
  for (char c : value) {
    uint32_t nibble;
    if (c >= '0' && c <= '9') nibble = c - '0';
    else if (c >= 'a' && c <= 'f') nibble = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') nibble = c - 'A' + 10;
    else throw std::runtime_error("prefix must contain exactly 8 hex digits");
    word = (word << 4) | nibble;
  }
  return word;
}

std::array<uint64_t, 16> MakeBlock(uint32_t prefix, uint64_t n) {
  std::array<uint64_t, 16> block{};
  const uint64_t group2 = n >> 42;
  const uint64_t group3 = (n >> 30) & 0xfff;
  const uint64_t group4 = (n >> 16) & 0x3fff;
  const uint64_t group5_head = n & 0xffff;

  // Hash the UUID's 16 RFC 9562 network-order bytes, not its 36-character
  // textual representation. Version (0100) and variant (10) bits are fixed.
  block[0] = (uint64_t(prefix) << 32) | (group2 << 16) |
             0x4000ULL | group3;
  block[1] = ((0x8000ULL | group4) << 48) | (group5_head << 32) |
             0x724d77edULL;
  block[2] = 0x8000000000000000ULL;  // SHA-512 padding after 16 bytes.
  block[15] = 16 * 8;
  return block;
}

std::array<uint64_t, 8> Compress(std::array<uint64_t, 16> schedule) {
  uint64_t a = kInitialHash[0], b = kInitialHash[1];
  uint64_t c = kInitialHash[2], d = kInitialHash[3];
  uint64_t e = kInitialHash[4], f = kInitialHash[5];
  uint64_t g = kInitialHash[6], h = kInitialHash[7];

  for (unsigned i = 0; i < 80; ++i) {
    uint64_t word;
    if (i < 16) {
      word = schedule[i];
    } else {
      const uint64_t x = schedule[(i - 2) & 15];
      const uint64_t y = schedule[(i - 15) & 15];
      word = (RotateRight(x, 19) ^ RotateRight(x, 61) ^ (x >> 6)) +
             schedule[(i - 7) & 15] +
             (RotateRight(y, 1) ^ RotateRight(y, 8) ^ (y >> 7)) +
             schedule[i & 15];
      schedule[i & 15] = word;
    }
    const uint64_t t1 = h +
        (RotateRight(e, 14) ^ RotateRight(e, 18) ^ RotateRight(e, 41)) +
        ((e & f) ^ (~e & g)) + kRoundConstants[i] + word;
    const uint64_t t2 =
        (RotateRight(a, 28) ^ RotateRight(a, 34) ^ RotateRight(a, 39)) +
        ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  return {a + kInitialHash[0], b + kInitialHash[1],
          c + kInitialHash[2], d + kInitialHash[3],
          e + kInitialHash[4], f + kInitialHash[5],
          g + kInitialHash[6], h + kInitialHash[7]};
}

std::string MakeUuid(const std::string& prefix, uint64_t n) {
  std::ostringstream out;
  const uint64_t group2 = n >> 42;
  const uint64_t group3 = (n >> 30) & 0xfff;
  const uint64_t group4 = (n >> 16) & 0x3fff;
  const uint64_t group5_head = n & 0xffff;
  out << prefix << '-' << std::hex << std::setfill('0')
      << std::setw(4) << group2 << "-4" << std::setw(3) << group3 << '-'
      << (8 + (group4 >> 12)) << std::setw(3) << (group4 & 0xfff) << '-'
      << std::setw(4) << group5_head << "724d77ed";
  return out.str();
}

std::string DigestHex(const std::array<uint64_t, 8>& digest) {
  std::ostringstream out;
  out << std::hex << std::setfill('0');
  for (uint64_t word : digest) out << std::setw(16) << word;
  return out.str();
}

uint64_t ParseU64(const char* value) {
  std::size_t used = 0;
  const std::string text(value);
  const uint64_t parsed = std::stoull(text, &used, 0);
  if (used != text.size()) throw std::runtime_error("invalid integer: " + text);
  return parsed;
}

struct Options {
  std::string prefix = "793870b2";
  uint64_t start = 0;
  uint64_t count = kSpaceSize;
  unsigned threads = std::thread::hardware_concurrency();
  std::string output;
};

Options ParseOptions(int argc, char** argv) {
  Options options;
  if (options.threads == 0) options.threads = 1;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (i + 1 >= argc) throw std::runtime_error("missing value after " + arg);
    if (arg == "--prefix") options.prefix = argv[++i];
    else if (arg == "--start") options.start = ParseU64(argv[++i]);
    else if (arg == "--count") options.count = ParseU64(argv[++i]);
    else if (arg == "--threads") options.threads = static_cast<unsigned>(ParseU64(argv[++i]));
    else if (arg == "--output") options.output = argv[++i];
    else throw std::runtime_error("unknown option: " + arg);
  }
  if (options.prefix.size() != 8) throw std::runtime_error("prefix must contain exactly 8 hex digits");
  if (options.threads == 0) throw std::runtime_error("threads must be positive");
  if (options.start >= kSpaceSize) throw std::runtime_error("start is outside the 58-bit UUIDv4 search space");
  options.count = std::min(options.count, kSpaceSize - options.start);
  return options;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    // Independent reference value: SHA-512 over the 16 raw bytes of
    // 793870b2-0000-4000-8000-0000724d77ed.
    constexpr char kSelfTestDigest[] =
        "86cfa9ee7399e50da96d61c7ce84dbc677beb9617d993915266f9bce8c580c97"
        "3733a924e8ec121a570dfa1239fc82889049cda7ba1b56653f0fc1699a06e717";
    if (DigestHex(Compress(MakeBlock(0x793870b2U, 0))) != kSelfTestDigest) {
      throw std::runtime_error("internal SHA-512/UUID byte encoding self-test failed");
    }

    const Options options = ParseOptions(argc, argv);
    const uint32_t prefix = ReadHex32(options.prefix);
    const uint64_t end = options.start + options.count;
    std::atomic<bool> found(false);
    std::atomic<uint64_t> answer(std::numeric_limits<uint64_t>::max());
    std::vector<std::thread> workers;
    const auto began = std::chrono::steady_clock::now();

    for (unsigned thread_id = 0; thread_id < options.threads; ++thread_id) {
      workers.emplace_back([&, thread_id] {
        for (uint64_t n = options.start + thread_id;
             n < end && !found.load(std::memory_order_relaxed);
             n += options.threads) {
          const auto digest = Compress(MakeBlock(prefix, n));
          // SHA-512 words are big-endian. H0 < 2^31 means its leading 33 bits
          // are all zero: four zero bytes plus the next byte's high bit.
          if ((digest[0] >> 31) == 0) {
            answer.store(n, std::memory_order_relaxed);
            found.store(true, std::memory_order_relaxed);
            break;
          }
        }
      });
    }
    for (auto& worker : workers) worker.join();

    const double seconds = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - began).count();
    if (!found.load()) {
      std::cout << "NO_MATCH\nstart=" << options.start
                << "\ncount=" << options.count << "\nseconds=" << seconds << '\n';
      return 0;
    }

    const uint64_t n = answer.load();
    const std::string uuid = MakeUuid(options.prefix, n);
    const std::string digest = DigestHex(Compress(MakeBlock(prefix, n)));
    const std::string result = "UUID=" + uuid + "\nSHA512=" + digest +
        "\nLEADING_33_ZERO_BITS=true\n";
    std::cout << result;
    if (!options.output.empty()) {
      std::ofstream file(options.output);
      if (!file) throw std::runtime_error("cannot open output file: " + options.output);
      file << result;
    }
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "error: " << error.what() << '\n';
    return 2;
  }
}
