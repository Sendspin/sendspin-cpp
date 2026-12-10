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

#include "platform/network_info.h"

// clang-format off
#include <cstdio>

#include <zephyr/net/net_if.h>
// clang-format on

namespace sendspin {
std::optional<MacAddressText> platform_get_interface_mac() {
    net_if* iface = net_if_get_default();
    if (iface == nullptr) {
        return std::nullopt;
    }
    const net_linkaddr* address = net_if_get_link_addr(iface);
    if (address == nullptr || address->len != 6) {
        return std::nullopt;
    }
    MacAddressText result{};
    std::snprintf(result.data(), result.size(), "%02x:%02x:%02x:%02x:%02x:%02x", address->addr[0],
                  address->addr[1], address->addr[2], address->addr[3], address->addr[4],
                  address->addr[5]);
    return result;
}
}  // namespace sendspin
