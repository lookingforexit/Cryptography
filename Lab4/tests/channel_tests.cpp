#include "channel.hpp"

#include <array>
#include <cstddef>
#include <future>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <gtest/gtest.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

// Проверяет сохранение границ сообщений, пустых сообщений и нулевых байтов.
TEST(Channel, PreservesMessagesAndBinaryData) {
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    crypto::Channel sender(sockets[0]);
    crypto::Channel receiver(sockets[1]);
    const std::vector data{std::byte{0}, std::byte{0xff}, std::byte{0}, std::byte{42}};
    sender.Send({});
    sender.Send(data);
    sender.Send(data);
    EXPECT_TRUE(receiver.Receive().empty());
    EXPECT_EQ(receiver.Receive(), data);
    EXPECT_EQ(receiver.Receive(), data);
}

// Передаёт сообщение больше буфера сокета одновременно с чтением.
TEST(Channel, TransfersLargeMessage) {
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    crypto::Channel sender(sockets[0]);
    crypto::Channel receiver(sockets[1]);
    std::vector<std::byte> data(1024 * 1024);
    for (std::size_t index = 0; index < data.size(); ++index) {
        data[index] = static_cast<std::byte>(index % 256);
    }
    auto task = std::async(std::launch::async, [&] {
        try {
            sender.Send(data);
        } catch (...) {
            sender.Close();
            throw;
        }
    });
    EXPECT_EQ(receiver.Receive(), data);
    task.get();
}

// Проверяет ограничение длины как при отправке, так и при чтении чужого заголовка.
TEST(Channel, RejectsOversizedFrames) {
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    crypto::Channel sender(sockets[0]);
    crypto::Channel receiver(sockets[1]);
    EXPECT_THROW(sender.Send(std::vector<std::byte>(1024 * 1024 + 1)), std::length_error);
    const std::array header{std::byte{0xff}, std::byte{0xff}, std::byte{0xff}, std::byte{0xff}};
    ASSERT_EQ(::send(sockets[0], header.data(), header.size(), MSG_NOSIGNAL), 4);
    EXPECT_THROW((void)receiver.Receive(), std::length_error);
}

// Проверяет обнаружение оборванного сообщения.
TEST(Channel, DetectsTruncatedMessage) {
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    crypto::Channel sender(sockets[0]);
    crypto::Channel receiver(sockets[1]);
    const std::array bytes{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{2}, std::byte{42}};
    ASSERT_EQ(::send(sockets[0], bytes.data(), bytes.size(), MSG_NOSIGNAL), 5);
    sender.Close();
    EXPECT_THROW((void)receiver.Receive(), std::runtime_error);
}

// Повторное закрытие не должно закрывать stdin (дескриптор 0).
TEST(Channel, RepeatedClosePreservesStandardInput) {
    if (::fcntl(STDIN_FILENO, F_GETFD) < 0) {
        GTEST_SKIP() << "stdin is already closed";
    }
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    crypto::Channel receiver(sockets[1]);
    {
        crypto::Channel sender(sockets[0]);
        sender.Close();
        sender.Close();
    }
    EXPECT_NE(::fcntl(STDIN_FILENO, F_GETFD), -1);
    EXPECT_THROW((void)receiver.Receive(), std::runtime_error);
}

// Отправка после отключения собеседника должна давать исключение, а не SIGPIPE.
TEST(Channel, SendToClosedPeerThrows) {
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    crypto::Channel sender(sockets[0]);
    crypto::Channel receiver(sockets[1]);
    receiver.Close();
    EXPECT_THROW(sender.Send({}), std::system_error);
}
