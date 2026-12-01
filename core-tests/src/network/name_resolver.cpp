#include "test_core.h"

using swoole::NameResolver;

// Each case owns its registry; kernel resolvers and previous tests must not affect lookup ordering.
class NameResolverTest : public ::testing::Test {
  protected:
    void SetUp() override {
        saved_resolvers.swap(SwooleTG.name_resolvers);
    }

    void TearDown() override {
        SwooleTG.name_resolvers.clear();
        saved_resolvers.swap(SwooleTG.name_resolvers);
    }

  private:
    std::list<NameResolver> saved_resolvers;
};

TEST_F(NameResolverTest, reset_detaches_payload_before_reentrant_destructor) {
    NameResolver::Context ctx;
    int payload = 0;
    int releases = 0;
    ctx.type = AF_INET6;
    ctx.timeout = 0.5;
    ctx.with_port = true;
    ctx.private_data = &payload;
    ctx.resolver = &payload;
    ctx.resolver_owner = std::make_shared<int>(0);
    std::weak_ptr<void> owner = ctx.resolver_owner;
    ctx.cluster_ = ctx.final_ = ctx.exhausted = true;
    ctx.name = "previous.test";
    ctx.family = AF_INET;
    ctx.dtor = [&](void *data) {
        EXPECT_EQ(data, &payload);
        EXPECT_EQ(ctx.private_data, nullptr);
        EXPECT_FALSE(ctx.dtor);
        EXPECT_FALSE(owner.expired());
        releases++;
        // PHP destructors may re-enter the same Context while its old payload is being released.
        ctx.reset();
    };

    ctx.reset();
    ctx.reset();
    EXPECT_EQ(releases, 1);
    EXPECT_TRUE(owner.expired());
    EXPECT_EQ(ctx.private_data, nullptr);
    EXPECT_FALSE(ctx.dtor);
    EXPECT_EQ(ctx.resolver, nullptr);
    EXPECT_FALSE(ctx.cluster_);
    EXPECT_FALSE(ctx.final_);
    EXPECT_FALSE(ctx.exhausted);
    EXPECT_TRUE(ctx.name.empty());
    EXPECT_EQ(ctx.family, 0);
    // Reset lookup state without changing the caller's lookup options.
    EXPECT_EQ(ctx.type, AF_INET6);
    EXPECT_EQ(ctx.timeout, 0.5);
    EXPECT_TRUE(ctx.with_port);
}

TEST_F(NameResolverTest, context_destruction_releases_payload_before_owner) {
    std::vector<int> releases;
    int payload = 0;
    do {
        NameResolver::Context ctx;
        ctx.private_data = &payload;
        ctx.resolver_owner = std::shared_ptr<void>(new int(0), [&](void *data) {
            releases.push_back(2);
            delete static_cast<int *>(data);
        });
        std::weak_ptr<void> owner = ctx.resolver_owner;
        ctx.dtor = [&, owner](void *data) {
            EXPECT_EQ(data, &payload);
            EXPECT_FALSE(owner.expired());
            releases.push_back(1);
        };
    } while (0);
    EXPECT_EQ(releases, (std::vector<int>{1, 2}));
}

TEST_F(NameResolverTest, reset_without_payload_or_destructor) {
    NameResolver::Context ctx;
    int calls = 0;
    ctx.dtor = [&](void *) { calls++; };
    ctx.reset();
    EXPECT_EQ(calls, 0);
    EXPECT_FALSE(ctx.dtor);

    int payload = 0;
    ctx.private_data = &payload;
    ctx.reset();
    EXPECT_EQ(ctx.private_data, nullptr);
    EXPECT_EQ(calls, 0);
}

TEST_F(NameResolverTest, traversal_preserves_order_and_releases_removed_owner_after_stop) {
    int ids[] = {1, 2, 3};
    std::vector<int> visited;
    auto releases = std::make_shared<int>(0);
    for (int index : {1, 2, 0}) {
        NameResolver resolver{};
        resolver.private_data = &ids[index];
        resolver.type = NameResolver::TYPE_USER;
        resolver.owner = std::shared_ptr<void>(new int(ids[index]), [releases](void *data) {
            (*releases)++;
            delete static_cast<int *>(data);
        });
        swoole_name_resolver_add(resolver, index != 0);
    }

    swoole_name_resolver_each([&](const std::list<NameResolver>::iterator &iter) {
        const int id = *static_cast<int *>(iter->private_data);
        visited.push_back(id);
        EXPECT_EQ(*releases, 0);
        return id == 1 ? SW_TRAVERSE_REMOVE : SW_TRAVERSE_STOP;
    });
    EXPECT_EQ(visited, (std::vector<int>{1, 2}));
    EXPECT_EQ(*releases, 1);
    ASSERT_EQ(SwooleTG.name_resolvers.size(), 2);

    visited.clear();
    swoole_name_resolver_each([&](const std::list<NameResolver>::iterator &iter) {
        visited.push_back(*static_cast<int *>(iter->private_data));
        return SW_TRAVERSE_KEEP;
    });
    EXPECT_EQ(visited, (std::vector<int>{2, 3}));
    EXPECT_EQ(*releases, 1);
}

TEST_F(NameResolverTest, exhausted_lookup_resets_on_name_or_family_change) {
    int calls = 0;
    NameResolver resolver{};
    resolver.private_data = &calls;
    resolver.type = NameResolver::TYPE_USER;
    resolver.resolve = [&](const std::string &, NameResolver::Context *ctx, void *data) {
        calls++;
        ctx->resolver = data;
        ctx->exhausted = true;
        return ctx->type == AF_INET ? "192.0.2.1" : "2001:db8::1";
    };
    swoole_name_resolver_add(resolver);

    NameResolver::Context ctx;
    ctx.type = AF_INET;
    EXPECT_EQ(swoole_name_resolver_lookup("first.test", &ctx), "192.0.2.1");
    EXPECT_TRUE(swoole_name_resolver_lookup("first.test", &ctx).empty());
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
    EXPECT_TRUE(ctx.final_);
    EXPECT_EQ(calls, 1);

    EXPECT_EQ(swoole_name_resolver_lookup("second.test", &ctx), "192.0.2.1");
    EXPECT_EQ(calls, 2);
    ctx.type = AF_INET6;
    EXPECT_EQ(swoole_name_resolver_lookup("second.test", &ctx), "2001:db8::1");
    EXPECT_EQ(calls, 3);
    EXPECT_EQ(ctx.family, AF_INET6);
    EXPECT_FALSE(ctx.final_);
}

TEST_F(NameResolverTest, removed_binding_releases_owner_before_selecting_next_resolver) {
    auto owner = std::make_shared<int>(0);
    std::weak_ptr<void> retained = owner;
    int *identity = owner.get();
    NameResolver first{[](const std::string &, NameResolver::Context *ctx, void *data) {
                           ctx->resolver = data;
                           return "192.0.2.1";
                       },
                       identity,
                       NameResolver::TYPE_USER,
                       owner};
    swoole_name_resolver_add(first);
    first.owner.reset();
    owner.reset();

    NameResolver::Context ctx;
    ctx.type = AF_INET;
    EXPECT_EQ(swoole_name_resolver_lookup("resolver.test", &ctx), "192.0.2.1");
    swoole_name_resolver_each([&](const std::list<NameResolver>::iterator &iter) {
        return iter->private_data == identity ? SW_TRAVERSE_REMOVE : SW_TRAVERSE_KEEP;
    });
    EXPECT_FALSE(retained.expired());

    int fallback_calls = 0;
    NameResolver fallback{[&](const std::string &, NameResolver::Context *context, void *) {
                              EXPECT_TRUE(retained.expired());
                              EXPECT_EQ(context->resolver, nullptr);
                              fallback_calls++;
                              return "192.0.2.2";
                          },
                          &fallback_calls,
                          NameResolver::TYPE_USER};
    swoole_name_resolver_add(fallback);
    EXPECT_EQ(swoole_name_resolver_lookup("resolver.test", &ctx), "192.0.2.2");
    EXPECT_EQ(fallback_calls, 1);
    EXPECT_EQ(ctx.name, "resolver.test");
    EXPECT_EQ(ctx.family, AF_INET);
}

TEST_F(NameResolverTest, lookup_skips_other_resolvers_when_bound) {
    int first_calls = 0;
    int bound_calls = 0;
    for (int *calls : {&first_calls, &bound_calls}) {
        NameResolver resolver{[&, calls](const std::string &, NameResolver::Context *ctx, void *data) -> std::string {
                                  (*calls)++;
                                  if (calls == &first_calls) {
                                      return "";
                                  }
                                  ctx->resolver = data;
                                  return "192.0.2.2";
                              },
                              calls,
                              NameResolver::TYPE_USER};
        swoole_name_resolver_add(resolver);
    }
    NameResolver::Context ctx;
    ctx.type = AF_INET;
    EXPECT_EQ(swoole_name_resolver_lookup("resolver.test", &ctx), "192.0.2.2");
    EXPECT_EQ(swoole_name_resolver_lookup("resolver.test", &ctx), "192.0.2.2");
    EXPECT_EQ(first_calls, 1);
    EXPECT_EQ(bound_calls, 2);
}

TEST_F(NameResolverTest, lookup_keeps_snapshot_alive_when_callback_removes_resolver) {
    auto owner = std::make_shared<int>(0);
    std::weak_ptr<void> retained = owner;
    void *identity = owner.get();
    int first_calls = 0;
    NameResolver first{[&](const std::string &, NameResolver::Context *, void *) -> std::string {
                           first_calls++;
                           swoole_name_resolver_each([&](const std::list<NameResolver>::iterator &iter) {
                               return iter->private_data == identity ? SW_TRAVERSE_REMOVE : SW_TRAVERSE_KEEP;
                           });
                           EXPECT_FALSE(retained.expired());
                           return "";
                       },
                       &first_calls,
                       NameResolver::TYPE_USER};
    swoole_name_resolver_add(first);
    NameResolver second{[&](const std::string &, NameResolver::Context *, void *) {
                            EXPECT_FALSE(retained.expired());
                            return "192.0.2.2";
                        },
                        identity,
                        NameResolver::TYPE_USER,
                        owner};
    swoole_name_resolver_add(second);
    second.owner.reset();
    owner.reset();

    NameResolver::Context ctx;
    ctx.type = AF_INET;
    EXPECT_EQ(swoole_name_resolver_lookup("resolver.test", &ctx), "192.0.2.2");
    EXPECT_EQ(first_calls, 1);
    EXPECT_TRUE(retained.expired());
    EXPECT_EQ(SwooleTG.name_resolvers.size(), 1);
}
