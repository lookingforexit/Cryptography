#include "test_support.hpp"
#include <gtest/gtest.h>
#include <sstream>
#include <tuple>

using namespace test_support;
using crypto::modes::CipherMode;
using crypto::padding::PaddingMode;
using crypto::context::SymmetricCipherContext;

class StreamConfiguration : public testing::TestWithParam<std::tuple<CipherMode, PaddingMode, int>> {};
TEST_P(StreamConfiguration, FileAndMemoryAgreeAcrossChunkBoundaries) {
    const auto [mode, padding, size] = GetParam();
    const auto iv = mode == CipherMode::ECB ? std::vector<std::byte>{} : Data(size);
    SymmetricCipherContext context(std::make_unique<XorCipher>(size), {}, mode, padding, iv);
    TempDirectory directory;
    const auto original = directory.path / "original";
    const auto encrypted = directory.path / "encrypted";
    const auto restored = directory.path / "restored";
    const std::size_t chunk = (65536 / size) * size;
    for (const auto length : {std::size_t{0}, std::size_t{1}, std::size_t(size - 1),
                             std::size_t(size), std::size_t(size + 1), chunk - 1, chunk,
                             chunk + 1, chunk * 2 + 3}) {
        SCOPED_TRACE(length);
        auto input = Data(length);
        Write(original, input);
        context.EncryptFileAsync(original, encrypted).get();
        context.DecryptFileAsync(encrypted, restored).get();
        EXPECT_EQ(Read(restored), input);
        EXPECT_EQ(Read(original), input);
        std::vector<std::byte> memory_encrypted, memory_decrypted;
        context.EncryptAsync(input, memory_encrypted).get();
        if (padding != PaddingMode::ISO10126) {
            EXPECT_EQ(Read(encrypted), memory_encrypted);
        }
        context.DecryptAsync(Read(encrypted), memory_decrypted).get();
        EXPECT_EQ(memory_decrypted, input);
        Write(encrypted, memory_encrypted);
        context.DecryptFileAsync(encrypted, restored).get();
        EXPECT_EQ(Read(restored), input);
    }
}
INSTANTIATE_TEST_SUITE_P(AllModesPaddingsAndBlocks, StreamConfiguration,
    testing::Combine(testing::ValuesIn(modes), testing::ValuesIn(paddings), testing::Values(16,24,32)));

TEST(Streams, ZeroPaddingMatchesMemoryEvenForLongZeroRuns) {
    XorCipher cipher;
    auto strategy = crypto::modes::MakeCipherModeStrategy(CipherMode::CBC, Data(16));
    for (bool all_zero : {false, true}) {
        std::vector<std::byte> plain(3 * 65536, std::byte{0});
        if (!all_zero) plain[12] = std::byte{1};
        auto encrypted = strategy->Encrypt(cipher, plain, PaddingMode::Zeros);
        std::string bytes(reinterpret_cast<const char*>(encrypted.data()), encrypted.size());
        std::istringstream input(bytes);
        std::ostringstream output;
        strategy->DecryptStream(cipher, input, output, PaddingMode::Zeros);
        const auto expected = strategy->Decrypt(cipher, encrypted, PaddingMode::Zeros);
        EXPECT_EQ(output.str(), std::string(reinterpret_cast<const char*>(expected.data()), expected.size()));
        plain.back() = std::byte{1};
        encrypted = strategy->Encrypt(cipher, plain, PaddingMode::Zeros);
        input = std::istringstream(std::string(reinterpret_cast<const char*>(encrypted.data()), encrypted.size()));
        output = std::ostringstream{};
        strategy->DecryptStream(cipher, input, output, PaddingMode::Zeros);
        EXPECT_EQ(output.str(), std::string(reinterpret_cast<const char*>(plain.data()), plain.size()));
    }
}
namespace {
class FailingBuffer : public std::streambuf {
public:
    explicit FailingBuffer(bool fail_write) : fail_write_(fail_write) {}
private:
    std::streamsize xsputn(const char*, std::streamsize count) override { return fail_write_ ? 0 : count; }
    int sync() override { return -1; }
    bool fail_write_;
};
class FailingInput : public std::streambuf {
    std::streamsize xsgetn(char*, std::streamsize) override { throw std::runtime_error("read failed"); }
};
class GeneratedInput : public std::streambuf {
public:
    std::size_t consumed = 0;
    static constexpr std::size_t size = 2 * 1024 * 1024 + 3;
private:
    std::streamsize xsgetn(char* buffer, std::streamsize count) override {
        const auto actual = std::min<std::size_t>(count, size - consumed);
        std::fill_n(buffer, actual, 'x');
        consumed += actual;
        return static_cast<std::streamsize>(actual);
    }
};
class CountingOutput : public std::streambuf {
public:
    explicit CountingOutput(const GeneratedInput& source) : source_(source) {}
    std::size_t written = 0;
    std::size_t first_write_consumed = 0;
private:
    std::streamsize xsputn(const char*, std::streamsize count) override {
        if (written == 0) first_write_consumed = source_.consumed;
        written += count;
        return count;
    }
    const GeneratedInput& source_;
};
}
TEST(Streams, ReportsWriteAndFlushFailures) {
    XorCipher cipher;
    auto strategy = crypto::modes::MakeCipherModeStrategy(CipherMode::ECB);
    for (bool fail_write : {false, true}) {
        FailingBuffer buffer(fail_write);
        std::ostream output(&buffer);
        std::istringstream input("hello");
        EXPECT_THROW(strategy->EncryptStream(cipher, input, output, PaddingMode::PKCS7), std::runtime_error);
        output.clear();
        const auto encrypted = strategy->Encrypt(cipher, Data(7), PaddingMode::PKCS7);
        std::istringstream encrypted_input(std::string(reinterpret_cast<const char*>(encrypted.data()), encrypted.size()));
        EXPECT_THROW(strategy->DecryptStream(cipher, encrypted_input, output, PaddingMode::PKCS7), std::runtime_error);
    }
}
TEST(Streams, ReportsReadFailures) {
    XorCipher cipher;
    auto strategy = crypto::modes::MakeCipherModeStrategy(CipherMode::ECB);
    FailingInput buffer;
    std::istream input(&buffer);
    std::ostringstream output;
    EXPECT_THROW(strategy->EncryptStream(cipher, input, output, PaddingMode::PKCS7), std::runtime_error);
    input.clear();
    EXPECT_THROW(strategy->DecryptStream(cipher, input, output, PaddingMode::PKCS7), std::runtime_error);
}
TEST(Streams, ProducesOutputBeforeReadingEntireInput) {
    XorCipher cipher;
    for (auto mode : modes) {
        GeneratedInput source;
        CountingOutput sink(source);
        std::istream input(&source);
        std::ostream output(&sink);
        auto strategy = crypto::modes::MakeCipherModeStrategy(mode,
            mode == CipherMode::ECB ? std::vector<std::byte>{} : Data(16));
        strategy->EncryptStream(cipher, input, output, PaddingMode::PKCS7);
        EXPECT_EQ(source.consumed, GeneratedInput::size);
        EXPECT_LE(sink.first_write_consumed, 65536);
        EXPECT_EQ(sink.written, (GeneratedInput::size / 16 + 1) * 16);
    }
}
TEST(Streams, RejectsTruncatedCiphertextAndInvalidPadding) {
    XorCipher cipher;
    for (auto mode : modes) for (auto padding : paddings) {
        auto strategy = crypto::modes::MakeCipherModeStrategy(mode,
            mode == CipherMode::ECB ? std::vector<std::byte>{} : Data(16));
        std::istringstream input("short");
        std::ostringstream output;
        EXPECT_THROW(strategy->DecryptStream(cipher, input, output, padding), std::invalid_argument);
    }
    auto strategy = crypto::modes::MakeCipherModeStrategy(CipherMode::ECB);
    std::istringstream input(std::string(16, char(0xaa)));
    std::ostringstream output;
    EXPECT_THROW(strategy->DecryptStream(cipher, input, output, PaddingMode::PKCS7), std::invalid_argument);
}
TEST(FileContext, RejectsSameFileAndHardLinkWithoutTruncatingSource) {
    TempDirectory directory;
    const auto source = directory.path / "source";
    const auto alias = directory.path / "alias";
    const auto input = Data(19);
    Write(source, input);
    std::filesystem::create_hard_link(source, alias);
    SymmetricCipherContext context(std::make_unique<XorCipher>(), {}, CipherMode::ECB, PaddingMode::PKCS7);
    EXPECT_THROW(context.EncryptFileAsync(source, source).get(), std::invalid_argument);
    EXPECT_THROW(context.DecryptFileAsync(source, alias).get(), std::invalid_argument);
    EXPECT_EQ(Read(source), input);
}
TEST(FileContext, PropagatesOpenErrorsThroughFuture) {
    TempDirectory directory;
    const auto source = directory.path / "source";
    Write(source, Data(8));
    SymmetricCipherContext context(std::make_unique<XorCipher>(), {}, CipherMode::ECB, PaddingMode::PKCS7);
    EXPECT_THROW(context.EncryptFileAsync(directory.path / "missing", directory.path / "out").get(), std::runtime_error);
    EXPECT_THROW(context.DecryptFileAsync(directory.path / "missing", directory.path / "out").get(), std::runtime_error);
    EXPECT_THROW(context.EncryptFileAsync(source, directory.path).get(), std::runtime_error);
    EXPECT_THROW(context.DecryptFileAsync(source, directory.path / "missing" / "out").get(), std::runtime_error);
}
TEST(FileContext, RealRijndaelFilesAcrossAllModes) {
    TempDirectory directory;
    const auto source = directory.path / "source";
    const auto encrypted = directory.path / "encrypted";
    const auto restored = directory.path / "restored";
    const auto input = Data(65536 + 71);
    Write(source, input);
    for (auto mode : modes) {
        SymmetricCipherContext context(std::make_unique<crypto::cipher::Rijndael>(24, std::byte{0x1d}),
            Data(32), mode, PaddingMode::PKCS7,
            mode == CipherMode::ECB ? std::vector<std::byte>{} : Data(24));
        context.EncryptFileAsync(source, encrypted).get();
        context.DecryptFileAsync(encrypted, restored).get();
        EXPECT_EQ(Read(restored), input);
    }
}
#ifdef __linux__
#include <csignal>
#include <sys/resource.h>
#include <unistd.h>
TEST(FileContext, BufferedFileWriteFailureReachesFutureGet) {
    TempDirectory directory;
    const auto source = directory.path / "source";
    const auto output = directory.path / "output";
    Write(source, Data(1));
    EXPECT_EXIT({
        std::signal(SIGXFSZ, SIG_IGN);
        rlimit limit{};
        limit.rlim_cur = limit.rlim_max = 1;
        if (setrlimit(RLIMIT_FSIZE, &limit) != 0) _exit(2);
        try {
            SymmetricCipherContext context(std::make_unique<XorCipher>(), {}, CipherMode::ECB, PaddingMode::PKCS7);
            context.EncryptFileAsync(source, output).get();
        } catch (const std::runtime_error&) {
            _exit(0);
        }
        _exit(1);
    }, testing::ExitedWithCode(0), "");
}
#endif
