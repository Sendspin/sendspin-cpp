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

#include <cstdio>
#include <string_view>

#include <sendspin/client.h>
#include <sendspin/metadata_role.h>

#include <zephyr/kernel.h>
#include <zephyr/net/net_if.h>

class Network final : public sendspin::SendspinNetworkProvider {
public:
    bool is_network_ready() override {
        auto* iface = net_if_get_default();
        return iface != nullptr && net_if_is_up(iface) &&
               net_if_ipv4_get_global_addr(iface, NET_ADDR_PREFERRED) != nullptr;
    }
};

class Listener final : public sendspin::SendspinClientListener {
public:
    void on_pairing_code(std::string_view code, sendspin::SendspinPairingCodeFormat) override {
        std::printf("Sendspin pairing code: %.*s\n", static_cast<int>(code.size()), code.data());
    }
};

int main() {
    Network network;
    Listener listener;
    sendspin::SendspinClientConfig config;
    config.name = "Zephyr Sendspin";
    config.pairing_code_out_channels = {sendspin::SendspinPairingCodeChannel::DISPLAY};
    config.pairing_code_formats = {sendspin::SendspinPairingCodeFormat::DIGITS};
    sendspin::SendspinClient client(config);
    client.set_network_provider(&network);
    client.set_listener(&listener);
#ifdef SENDSPIN_ENABLE_METADATA
    client.add_metadata();
#endif
#ifdef SENDSPIN_ENABLE_CONTROLLER
    client.add_controller();
#endif
    // This minimal example keeps its identity and pairing records only for this boot.
    // A product should supply SendspinPersistenceProvider backed by Zephyr settings/NVS.
    if (!client.start()) {
        std::printf("Sendspin startup failed\n");
        return 0;
    }
    bool connecting = false;
    for (;;) {
        client.loop();
        const bool ready = network.is_network_ready();
        if (ready && !connecting) {
            client.connect_to(CONFIG_SENDSPIN_SAMPLE_SERVER_URL);
            connecting = true;
        }
        if (!ready) {
            connecting = false;
        }
        k_sleep(K_MSEC(10));
    }
}
