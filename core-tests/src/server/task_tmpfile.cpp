#include "test_core.h"
#include "swoole_server.h"
#include "swoole_message_bus.h"

#include <unistd.h>

using swoole::EventData;
using swoole::PacketTask;
using swoole::Server;

TEST(task_tmpfile, discard_removes_spilled_payload) {
    EventData task{};
    const std::string payload(sizeof(task.data) + 16, 'x');
    ASSERT_TRUE(Server::task_pack(&task, payload.data(), payload.size()));
    ASSERT_TRUE(task.info.ext_flags & SW_TASK_TMPFILE);

    PacketTask packet{};
    memcpy(&packet, task.data, sizeof(packet));
    ASSERT_EQ(access(packet.tmpfile, F_OK), 0);

    Server::discard_task_tmpfile(&task);
    ASSERT_NE(access(packet.tmpfile, F_OK), 0);
}

TEST(task_tmpfile, discard_ignores_inline_payload) {
    EventData task{};
    ASSERT_TRUE(Server::task_pack(&task, SW_STRL("inline")));
    ASSERT_FALSE(task.info.ext_flags & SW_TASK_TMPFILE);
    Server::discard_task_tmpfile(&task);
    ASSERT_EQ(std::string(task.data, task.info.len), "inline");
}
