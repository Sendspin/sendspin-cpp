// Copyright 2026 Sendspin Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// Destroying a running SendspinClient must join every threaded role (player sync task, artwork
/// decode, visualizer drain) before the members those threads touch are destroyed.

#include "sendspin/artwork_role.h"
#include "sendspin/client.h"
#include "sendspin/config.h"
#include "sendspin/player_role.h"
#include "sendspin/visualizer_role.h"

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <thread>

namespace sendspin {
namespace {

class NullNetworkProvider : public SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        return false;  // Keeps the WebSocket server from starting; no network is involved
    }
};

class NullPlayerListener : public PlayerRoleListener {
public:
    size_t on_audio_output(std::span<const uint8_t> pcm, const AudioFormat& /*format*/,
                           uint32_t /*timeout_ms*/) override {
        return pcm.size();
    }
};

// No explicit assertions on the teardown: std::thread's destructor calls std::terminate on a
// still-joinable thread, so a role that fails to join aborts the test, and the sanitizers catch
// a use-after-free against state a role thread still touches as the client unwinds.
//
// Coverage gap: this test does not assert that each role's stop() returns promptly. A role
// whose stop() no longer wakes its thread's blocking receive still passes here, after waiting
// out that receive's fallback timeout. Promptness is a latency property and the suite does not
// make elapsed time a pass/fail condition; the primitive tests pin that wake_receiver() itself
// interrupts a blocked receive, and each role's stop() is one visible call next to its stop
// flag.
TEST(ClientTeardown, JoinsEveryThreadedRoleOnDestruction) {
    NullNetworkProvider network;
    NullPlayerListener player_listener;

    for (int run = 0; run < 3; ++run) {
        SendspinClientConfig config;
        config.name = "Teardown Test Client";

        auto client = std::make_unique<SendspinClient>(config);
        client->set_network_provider(&network);

        PlayerRoleConfig player_cfg;
        player_cfg.audio_formats.push_back({SendspinCodecFormat::PCM, 2, 48000, 16});
        player_cfg.audio_buffer_capacity = 64 * 1024;
        auto& player = client->add_player(std::move(player_cfg));
        player.set_listener(&player_listener);

        ArtworkRoleConfig art_cfg;
        art_cfg.preferred_formats.push_back({.width = 100, .height = 100});
        client->add_artwork(std::move(art_cfg));

        VisualizerRoleConfig vis_cfg;
        vis_cfg.stream.types.push_back(VisualizerDataType::LOUDNESS);
        vis_cfg.support.buffer_capacity = 4096;
        vis_cfg.stream.rate_max = 30;
        client->add_visualizer(std::move(vis_cfg));

        ASSERT_TRUE(client->start());

        if (run > 0) {
            // Run 0 tears down mid-startup; later runs tear down threads parked in receives.
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }

        client.reset();
    }
}

}  // namespace
}  // namespace sendspin
