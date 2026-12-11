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

#include "ws_server.h"

#include "connection.h"
#include "inline_text.h"
#include "platform/logging.h"
#include "platform/time.h"
#include "server_connection.h"
#include <ixwebsocket/IXCancellationRequest.h>
#include <ixwebsocket/IXConnectionState.h>
#include <ixwebsocket/IXHttp.h>
#include <ixwebsocket/IXNetSystem.h>
#include <ixwebsocket/IXSocket.h>
#include <ixwebsocket/IXSocketServer.h>
#include <ixwebsocket/IXWebSocket.h>
#include <ixwebsocket/IXWebSocketHttpHeaders.h>
#include <ixwebsocket/IXWebSocketMessage.h>
#include <ixwebsocket/IXWebSocketMessageType.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <utility>

namespace sendspin {

static const char* const TAG = "sendspin.ws_server";

// Most bytes of an IXWebSocket error reason a log line prints. A reason can quote the client's HTTP
// request line or a header value, which IXWebSocket does not bound, so a longer one is cut and its
// start kept. The escaped copy, four times this, sits on IXWebSocket's own thread, which is
// host-only.
static constexpr size_t IX_ERROR_REASON_LOG_BYTES = 256;

/// @brief Deadline (seconds) for an accepted socket to complete its WebSocket handshake.
///
/// This is the host counterpart of the ESP build's WS_UPGRADE_TIMEOUT_US: sockets that never
/// speak WebSocket are closed inside the transport layer and stay invisible to the manager.
/// IXWebSocket's own server default happens to be the same 3 s, but the delivery contract in
/// ws_server.h depends on the bound existing, so it is pinned here explicitly rather than
/// inherited from a dependency default an IXWebSocket upgrade could silently rescope.
static constexpr int WS_HANDSHAKE_TIMEOUT_SECS = 3;

/// @brief A wildcard address start() tries to listen on.
struct ListenAddress {
    const char* host;
    int family;
};

/// @brief The addresses start() tries in order, keeping the first that binds. The IPv4 entry
/// covers a host with IPv6 disabled or not dual-stack (ipv6_wildcard_is_dual_stack()).
static constexpr ListenAddress LISTEN_ADDRESSES[] = {{"::", AF_INET6}, {"0.0.0.0", AF_INET}};

/// @brief Whether a socket bound to "::" also accepts IPv4 peers. IXWebSocket opens and binds the
/// socket inside listen() and never sets IPV6_V6ONLY, so the platform default decides: read here
/// on Linux and macOS (off unless an admin turned it on), assumed IPv6-only elsewhere.
static bool ipv6_wildcard_is_dual_stack() {
#if defined(__linux__)
    std::FILE* file = std::fopen("/proc/sys/net/ipv6/bindv6only", "r");
    if (file == nullptr) {
        return false;
    }
    const int value = std::fgetc(file);
    std::fclose(file);
    return value == '0';
#elif defined(__APPLE__)
    int v6only = 1;
    size_t size = sizeof(v6only);
    return sysctlbyname("net.inet6.ip6.v6only", &v6only, &size, nullptr, 0) == 0 && v6only == 0;
#else
    return false;
#endif
}

/// @brief IXWebSocket server that refuses an upgrade request carrying an Origin header with a 403
/// before the handshake, so the connection callback never sees it (connection.md "Server
/// Initiated Connections").
class SendspinWsServer::OriginCheckingServer final : public ix::WebSocketServer {
public:
    using ix::WebSocketServer::WebSocketServer;

private:
    /// @brief Runs on the socket's own IXWebSocket thread. Reads the request under the handshake
    /// deadline and hands it to the handshake, which then does not read it again (the shape of
    /// IXWebSocket's own HttpServer::handleConnection()).
    void handleConnection(std::unique_ptr<ix::Socket> socket,
                          std::shared_ptr<ix::ConnectionState> state) override {
        ix::HttpRequestPtr request = read_upgrade_request(socket);
        if (request == nullptr) {
            SS_LOGD(TAG, "Closing a socket whose upgrade request is malformed or late");
            send_refusal(socket, "400 Bad Request");
        } else if (request->headers.find("Origin") != request->headers.end()) {
            // The header map compares names case-insensitively.
            SS_LOGW(TAG, "Refusing a WebSocket upgrade that carries an Origin header");
            send_refusal(socket, "403 Forbidden");
        } else {
            this->handleUpgrade(std::move(socket), state, std::move(request));
        }
        state->setTerminated();
    }

    /// @brief Reads an upgrade request's line and headers under the handshake deadline, as
    /// IXWebSocket's own handshake does, leaving any body unread.
    /// @return The request, or nullptr when it is malformed or not complete by the deadline.
    static ix::HttpRequestPtr read_upgrade_request(std::unique_ptr<ix::Socket>& socket) {
        const ix::CancellationRequest deadline = deadline_after(WS_HANDSHAKE_TIMEOUT_SECS);
        const auto [line_read, line] = socket->readLine(deadline);
        if (!line_read) {
            return nullptr;
        }
        auto [headers_read, headers] = ix::parseHttpHeaders(socket, deadline);
        if (!headers_read) {
            return nullptr;
        }
        const auto [method, uri, version] = ix::Http::parseRequestLine(line);
        return std::make_shared<ix::HttpRequest>(uri, method, version, std::string(), headers);
    }

    /// @brief Answers an upgrade request with @p status and no body; the socket closes when the
    /// caller drops it.
    static void send_refusal(std::unique_ptr<ix::Socket>& socket, const char* status) {
        // Bounded like IXWebSocket's own handshake error response (WebSocketHandshake).
        socket->writeBytes(std::string("HTTP/1.1 ") + status +
                               "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                           deadline_after(1));
    }

    /// @brief A cancellation that fires @p secs from now on platform_time_us()'s monotonic
    /// clock, so a wall-clock step cannot stretch or cut short the deadline (IXWebSocket's own
    /// makeCancellationRequestWithTimeout() measures system_clock).
    static ix::CancellationRequest deadline_after(int secs) {
        const int64_t deadline_us = platform_time_us() + static_cast<int64_t>(secs) * 1000000;
        return [deadline_us] { return platform_time_us() >= deadline_us; };
    }
};

SendspinWsServer::~SendspinWsServer() {
    this->stop();
}

bool SendspinWsServer::start(bool /*task_stack_in_psram*/, unsigned /*task_priority*/,
                             size_t /*task_stack_size*/) {
    if (this->server_ != nullptr) {
        SS_LOGW(TAG, "Server already started");
        return true;
    }

    // Winsock needs WSAStartup() before the first socket call, which IXWebSocket leaves to the
    // application; a no-op on POSIX. Never undone: Windows releases it at process exit.
    static const bool NET_READY = ix::initNetSystem();
    if (!NET_READY) {
        SS_LOGE(TAG, "Failed to initialize the network stack");
        return false;
    }

    SS_LOGI(TAG, "Starting server on port: %u (max connections: %d)",
            static_cast<unsigned int>(this->server_port_), this->max_connections_);

    // Create the IXWebSocket server on the configured port. Its address family is fixed at
    // construction, so each address gets its own server. max_connections_ is enforced here (IX
    // closes surplus sockets at accept), so the configured budget is real on host, matching the
    // ESP build's httpd max_open_sockets.
    const bool dual_stack = ipv6_wildcard_is_dual_stack();
    std::string last_error;
    for (const ListenAddress& address : LISTEN_ADDRESSES) {
        if (address.family == AF_INET6 && !dual_stack) {
            continue;
        }
        this->server_ = std::make_unique<OriginCheckingServer>(
            this->server_port_, address.host, ix::SocketServer::kDefaultTcpBacklog,
            this->max_connections_, WS_HANDSHAKE_TIMEOUT_SECS, address.family);
        auto result = this->server_->listen();
        if (result.first) {
            SS_LOGD(TAG, "Listening on %s", address.host);
            break;
        }
        SS_LOGD(TAG, "Could not listen on %s: %s", address.host, result.second.c_str());
        this->server_.reset();
        last_error = std::move(result.second);
    }
    if (this->server_ == nullptr) {
        SS_LOGE(TAG, "Error starting server: %s", last_error.c_str());
        return false;
    }

    this->server_->setOnConnectionCallback(
        [this](const std::weak_ptr<ix::WebSocket>& weak_ws,
               const std::shared_ptr<ix::ConnectionState>& /*state*/) {
            auto ws = weak_ws.lock();
            if (!ws) {
                return;
            }

            // A synthetic sockfd from a monotonic counter names the socket in the logs.
            static std::atomic<int> next_synthetic_sockfd{1};
            int synthetic_sockfd = next_synthetic_sockfd.fetch_add(1);
            if (synthetic_sockfd <= 0) {
                // Wrapped after ~2 billion connections; restart the sequence
                next_synthetic_sockfd.store(1);
                synthetic_sockfd = next_synthetic_sockfd.fetch_add(1);
            }

            SS_LOGD(TAG, "Accepted connection (synthetic sockfd %d), awaiting WS upgrade",
                    synthetic_sockfd);

            // This callback fires once OriginCheckingServer has read the upgrade request, before
            // the WebSocket handshake. Nothing is created or delivered here: a socket that fails
            // the handshake (a plain HTTP request, say) is closed by IXWebSocket without ever
            // surfacing an event. The manager only ever learns about connections that reach Open.
            //
            // The connection delivered for this socket, observed (the manager is its long-term
            // owner). Filled at Open so the Close event can report the connection by identity. A
            // never-delivered socket leaves it empty, and its Close is not reported (the manager
            // never knew the connection existed). Every callback below runs on this socket's
            // own IXWebSocket thread, so it needs no lock.
            auto delivered = std::make_shared<std::weak_ptr<SendspinServerConnection>>();
            ws->setOnMessageCallback([this, synthetic_sockfd, weak_ws,
                                      delivered](const ix::WebSocketMessagePtr& msg) {
                int64_t receive_time = platform_time_us();

                if (msg->type == ix::WebSocketMessageType::Message) {
                    // The reference keeps the connection alive for the hand-off. A connection the
                    // manager rejected at delivery or has since released is detached, so its
                    // frames are dropped inside handle_message().
                    auto conn = delivered->lock();
                    if (conn == nullptr) {
                        SS_LOGD(TAG, "Dropping message for released sockfd %d", synthetic_sockfd);
                        return;
                    }
                    conn->handle_message(msg->str, msg->binary, receive_time);

                } else if (msg->type == ix::WebSocketMessageType::Open) {
                    // The WebSocket upgrade completed: this is where the connection comes
                    // into existence for the rest of the library. Delivering here (rather
                    // than at accept) means the manager never has to reason about sockets
                    // that might not speak WebSocket, and a rejection's goodbye reaches the
                    // peer because the session is already Open.
                    auto self_ws = weak_ws.lock();
                    if (!self_ws) {
                        return;
                    }
                    if (!this->new_connection_callback_) {
                        SS_LOGW(TAG, "No new connection callback set, closing connection");
                        self_ws->close();
                        return;
                    }
                    auto connection =
                        std::make_shared<SendspinServerConnection>(std::move(self_ws));
                    connection->mark_ws_upgraded();
                    *delivered = connection;
                    if (!this->new_connection_callback_(connection)) {
                        // Refused: close the socket. The connection is released here, after the
                        // delivery returned, when `connection` goes out of scope. Unlike ESP,
                        // where the httpd session owns it until the session is freed, nothing
                        // needs to keep it: its destructor is trivial, the IX server holds the
                        // WebSocket, and holding it in `delivered` would make a reference cycle
                        // (WebSocket, this callback, the connection, its ws_) that only the Close
                        // event breaks.
                        connection->trigger_close();
                    }
                } else if (msg->type == ix::WebSocketMessageType::Close) {
                    SS_LOGD(TAG, "Client closed connection (synthetic sockfd %d)",
                            synthetic_sockfd);
                    // lock() fails once the manager (the sole long-term owner) has already
                    // released the connection; there is nothing left to notify it about.
                    // Otherwise the protocol task drops it once the messages before the close
                    // are processed.
                    if (auto conn = delivered->lock()) {
                        conn->notify_transport_closed();
                    }
                } else if (msg->type == ix::WebSocketMessageType::Error) {
                    // IXWebSocket's reason can quote the client's HTTP request, so it is the
                    // peer's text.
                    log_peer_text<IX_ERROR_REASON_LOG_BYTES>(
                        msg->errorInfo.reason, [](int size, const char* data) {
                            SS_LOGE(TAG, "WebSocket error: %.*s", size, data);
                        });
                }
            });
        });

    this->server_->start();
    return true;
}

void SendspinWsServer::stop() {
    if (this->server_ != nullptr) {
        SS_LOGD(TAG, "Stopping server");
        this->server_->stop();
        this->server_.reset();
    }
}

}  // namespace sendspin
