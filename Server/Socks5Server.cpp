#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include "Socks5Server.h"
#include "RATServer.h"
#include <iostream>

Socks5Server::Socks5Server(RATServer* server) : rat_server(server), next_proxy_id(1), next_conn_id(1) {
}

Socks5Server::~Socks5Server() {
    // 停止所有代理
    for (auto& pair : proxies) {
        StopProxy(pair.first);
    }
}

uint32_t Socks5Server::StartProxy(uint32_t client_id, uint16_t listen_port) {
    // 创建监听socket
    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_sock == INVALID_SOCKET) {
        return 0;
    }
    
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));
    
    sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(listen_port);
    
    if (bind(listen_sock, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(listen_sock);
        return 0;
    }
    
    if (listen(listen_sock, 10) == SOCKET_ERROR) {
        closesocket(listen_sock);
        return 0;
    }
    
    uint32_t proxy_id = next_proxy_id++;
    
    Socks5Proxy* proxy = new Socks5Proxy;
    proxy->proxy_id = proxy_id;
    proxy->client_id = client_id;
    proxy->listen_sock = listen_sock;
    proxy->listen_port = listen_port;
    proxy->running = true;
    proxy->accept_thread = new std::thread(&Socks5Server::AcceptThread, this, proxy);
    
    proxies[proxy_id] = proxy;
    
    std::cout << "[+] SOCKS5 proxy started: proxy_id=" << proxy_id 
              << ", port=" << listen_port << std::endl;
    
    return proxy_id;
}

void Socks5Server::StopProxy(uint32_t proxy_id) {
    auto it = proxies.find(proxy_id);
    if (it == proxies.end()) return;
    
    Socks5Proxy* proxy = it->second;
    proxy->running = false;
    
    // 关闭所有连接
    for (auto& conn_pair : proxy->connections) {
        Socks5Connection* conn = conn_pair.second;
        conn->running = false;
        if (conn->sock != INVALID_SOCKET) {
            closesocket(conn->sock);
        }
        if (conn->thread && conn->thread->joinable()) {
            conn->thread->join();
            delete conn->thread;
        }
        delete conn;
    }
    proxy->connections.clear();
    
    // 关闭监听socket
    if (proxy->listen_sock != INVALID_SOCKET) {
        closesocket(proxy->listen_sock);
    }
    
    // 停止接受线程
    if (proxy->accept_thread && proxy->accept_thread->joinable()) {
        proxy->accept_thread->join();
        delete proxy->accept_thread;
    }
    
    // 通知客户端停止
    auto client = rat_server->GetClient(proxy->client_id);
    if (client && client->connected) {
        rat_server->SendPacket(client->sock, PKT_SOCKS5_STOP, &proxy_id, sizeof(proxy_id));
    }
    
    delete proxy;
    proxies.erase(it);
    
    std::cout << "[-] SOCKS5 proxy stopped: proxy_id=" << proxy_id << std::endl;
}

Socks5Proxy* Socks5Server::GetProxy(uint32_t proxy_id) {
    auto it = proxies.find(proxy_id);
    return (it != proxies.end()) ? it->second : nullptr;
}

void Socks5Server::HandleConnect(uint32_t proxy_id, uint32_t conn_id, uint8_t result) {
    Socks5Proxy* proxy = GetProxy(proxy_id);
    if (!proxy) return;
    
    auto conn_it = proxy->connections.find(conn_id);
    if (conn_it == proxy->connections.end()) return;
    
    Socks5Connection* conn = conn_it->second;
    
    if (result != 0) {
        // 连接失败
        uint8_t response[] = {0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        send(conn->sock, (char*)response, sizeof(response), 0);
        
        closesocket(conn->sock);
        delete conn;
        proxy->connections.erase(conn_id);
    } else {
        // 连接成功
        uint8_t response[] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        send(conn->sock, (char*)response, sizeof(response), 0);
        
        // 启动数据转发线程
        conn->thread = new std::thread(&Socks5Server::ClientThread, this, conn);
    }
}

void Socks5Server::HandleData(uint32_t proxy_id, uint32_t conn_id, const uint8_t* data, uint32_t len) {
    Socks5Proxy* proxy = GetProxy(proxy_id);
    if (!proxy) return;
    
    auto conn_it = proxy->connections.find(conn_id);
    if (conn_it == proxy->connections.end()) return;
    
    Socks5Connection* conn = conn_it->second;
    
    // 发送数据到SOCKS5客户端
    send(conn->sock, (const char*)data, len, 0);
}

void Socks5Server::HandleClose(uint32_t proxy_id, uint32_t conn_id) {
    Socks5Proxy* proxy = GetProxy(proxy_id);
    if (!proxy) return;
    
    auto conn_it = proxy->connections.find(conn_id);
    if (conn_it == proxy->connections.end()) return;
    
    Socks5Connection* conn = conn_it->second;
    conn->running = false;
    
    if (conn->sock != INVALID_SOCKET) {
        closesocket(conn->sock);
    }
    
    if (conn->thread && conn->thread->joinable()) {
        conn->thread->join();
        delete conn->thread;
    }
    
    delete conn;
    proxy->connections.erase(conn_id);
}

void Socks5Server::AcceptThread(Socks5Proxy* proxy) {
    while (proxy->running) {
        fd_set rfds;
        struct timeval tv;
        FD_ZERO(&rfds);
        FD_SET(proxy->listen_sock, &rfds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
            continue;
        }
        
        sockaddr_in client_addr;
        int addr_len = sizeof(client_addr);
        SOCKET client_sock = accept(proxy->listen_sock, (sockaddr*)&client_addr, &addr_len);
        
        if (client_sock == INVALID_SOCKET) continue;
        
        std::cout << "[+] SOCKS5 new connection" << std::endl;
        
        // SOCKS5握手：接收认证方法
        uint8_t buf[512];
        int n = recv(client_sock, (char*)buf, sizeof(buf), 0);
        
        if (n < 2 || buf[0] != 0x05) {
            closesocket(client_sock);
            continue;
        }
        
        // 响应：无需认证
        uint8_t auth_response[] = {0x05, 0x00};
        send(client_sock, (char*)auth_response, sizeof(auth_response), 0);
        
        // 接收连接请求
        n = recv(client_sock, (char*)buf, sizeof(buf), 0);
        
        if (n < 10 || buf[0] != 0x05 || buf[1] != 0x01) {
            closesocket(client_sock);
            continue;
        }
        
        // 解析目标地址
        uint8_t addr_type = buf[3];
        char target_addr[256] = {0};
        uint16_t target_port = 0;
        
        if (addr_type == 0x01) {  // IPv4
            snprintf(target_addr, sizeof(target_addr), "%u.%u.%u.%u", 
                    buf[4], buf[5], buf[6], buf[7]);
            target_port = (buf[8] << 8) | buf[9];
        } else if (addr_type == 0x03) {  // 域名
            uint8_t len = buf[4];
            if (n >= 5 + len + 2) {
                memcpy(target_addr, &buf[5], len);
                target_addr[len] = '\0';
                target_port = (buf[5 + len] << 8) | buf[5 + len + 1];
            }
        } else {
            // 不支持IPv6
            uint8_t error_response[] = {0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            send(client_sock, (char*)error_response, sizeof(error_response), 0);
            closesocket(client_sock);
            continue;
        }
        
        // 创建连接对象
        uint32_t conn_id = next_conn_id++;
        
        Socks5Connection* conn = new Socks5Connection;
        conn->conn_id = conn_id;
        conn->sock = client_sock;
        conn->proxy_id = proxy->proxy_id;
        conn->client_id = proxy->client_id;
        conn->running = true;
        conn->thread = nullptr;
        
        proxy->connections[conn_id] = conn;
        
        // 通知客户端建立连接
        auto client = rat_server->GetClient(proxy->client_id);
        if (client && client->connected) {
            Socks5ConnectPacket pkt;
            pkt.proxy_id = proxy->proxy_id;
            pkt.conn_id = conn_id;
            pkt.addr_type = addr_type;
            strncpy_s(pkt.target_addr, target_addr, sizeof(pkt.target_addr) - 1);
            pkt.target_port = target_port;
            
            rat_server->SendPacket(client->sock, PKT_SOCKS5_CONNECT, &pkt, sizeof(pkt));
            
            std::cout << "[*] SOCKS5 connect request: " << target_addr << ":" << target_port << std::endl;
        } else {
            // 客户端不可用
            uint8_t error_response[] = {0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            send(client_sock, (char*)error_response, sizeof(error_response), 0);
            
            closesocket(client_sock);
            delete conn;
            proxy->connections.erase(conn_id);
        }
    }
}

void Socks5Server::ClientThread(Socks5Connection* conn) {
    char buf[8192];
    
    while (conn->running) {
        fd_set rfds;
        struct timeval tv;
        FD_ZERO(&rfds);
        FD_SET(conn->sock, &rfds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
            continue;
        }
        
        int n = recv(conn->sock, buf, sizeof(buf), 0);
        
        if (n <= 0) {
            // 连接关闭，通知客户端
            auto client = rat_server->GetClient(conn->client_id);
            if (client && client->connected) {
                Socks5ClosePacket pkt;
                pkt.proxy_id = conn->proxy_id;
                pkt.conn_id = conn->conn_id;
                rat_server->SendPacket(client->sock, PKT_SOCKS5_CLOSE, &pkt, sizeof(pkt));
            }
            break;
        }
        
        // 转发数据到客户端
        auto client = rat_server->GetClient(conn->client_id);
        if (client && client->connected) {
            uint8_t* packet_buf = new uint8_t[sizeof(Socks5DataPacket) + n];
            Socks5DataPacket* data_pkt = (Socks5DataPacket*)packet_buf;
            data_pkt->proxy_id = conn->proxy_id;
            data_pkt->conn_id = conn->conn_id;
            data_pkt->data_len = n;
            memcpy(packet_buf + sizeof(Socks5DataPacket), buf, n);
            
            rat_server->SendPacket(client->sock, PKT_SOCKS5_DATA, packet_buf, sizeof(Socks5DataPacket) + n);
            delete[] packet_buf;
        } else {
            break;
        }
    }
}

