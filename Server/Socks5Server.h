#ifndef SOCKS5_SERVER_H
#define SOCKS5_SERVER_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <thread>
#include <map>
#include <atomic>
#include <string>
#include "../Common/protocol.h"

// SOCKS5连接
struct Socks5Connection {
    uint32_t conn_id;
    SOCKET sock;
    uint32_t proxy_id;
    uint32_t client_id;
    std::thread* thread;
    bool running;
};

// SOCKS5代理
struct Socks5Proxy {
    uint32_t proxy_id;
    uint32_t client_id;
    SOCKET listen_sock;
    uint16_t listen_port;
    std::map<uint32_t, Socks5Connection*> connections;
    std::thread* accept_thread;
    bool running;
};

class RATServer; // 前向声明

class Socks5Server {
public:
    Socks5Server(RATServer* server);
    ~Socks5Server();
    
    uint32_t StartProxy(uint32_t client_id, uint16_t listen_port);
    void StopProxy(uint32_t proxy_id);
    Socks5Proxy* GetProxy(uint32_t proxy_id);
    std::map<uint32_t, Socks5Proxy*> GetProxies() { return proxies; }
    
    void HandleConnect(uint32_t proxy_id, uint32_t conn_id, uint8_t result);
    void HandleData(uint32_t proxy_id, uint32_t conn_id, const uint8_t* data, uint32_t len);
    void HandleClose(uint32_t proxy_id, uint32_t conn_id);
    
private:
    void AcceptThread(Socks5Proxy* proxy);
    void ClientThread(Socks5Connection* conn);
    
    RATServer* rat_server;
    std::map<uint32_t, Socks5Proxy*> proxies;
    std::atomic<uint32_t> next_proxy_id;
    std::atomic<uint32_t> next_conn_id;
};

#endif

