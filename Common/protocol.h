#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

// 数据包类型
#define PKT_HEARTBEAT         0x01
#define PKT_CLIENT_INFO       0x02
#define PKT_SHELL_START       0x03
#define PKT_SHELL_STOP        0x04
#define PKT_SHELL_INPUT       0x05
#define PKT_SHELL_OUTPUT      0x06
#define PKT_FILE_LIST_REQ     0x07
#define PKT_FILE_LIST_RESP    0x08
#define PKT_FILE_DOWNLOAD_REQ 0x09
#define PKT_FILE_CHUNK        0x0A  // 文件块传输
#define PKT_FILE_UPLOAD_REQ   0x0B
#define PKT_FILE_UPLOAD_RSP   0x0C
#define PKT_FILE_DELETE_REQ   0x0D
#define PKT_FILE_DELETE_RSP   0x0E
#define PKT_CLIENT_EXIT       0x0F  // 退出客户端
#define PKT_FILE_CHMOD_REQ    0x38  // 修改文件权限
#define PKT_FILE_CHMOD_RSP    0x39  // 权限修改响应
#define PKT_FILE_TOUCH_REQ    0x3A  // 修改文件时间戳
#define PKT_FILE_TOUCH_RSP    0x3B  // 时间戳修改响应

// 端口转发
#define PKT_PORT_FWD_START    0x10  // 开始端口转发
#define PKT_PORT_FWD_STOP     0x11  // 停止端口转发
#define PKT_PORT_FWD_CONNECT  0x12  // 新连接建立
#define PKT_PORT_FWD_DATA     0x13  // 转发数据
#define PKT_PORT_FWD_CLOSE    0x14  // 关闭连接

// SOCKS5代理
#define PKT_SOCKS5_START      0x20  // 启动SOCKS5代理
#define PKT_SOCKS5_STOP       0x21  // 停止SOCKS5代理
#define PKT_SOCKS5_CONNECT    0x22  // SOCKS5连接请求
#define PKT_SOCKS5_DATA       0x23  // SOCKS5数据
#define PKT_SOCKS5_CLOSE      0x24  // SOCKS5关闭连接

// 系统信息和进程管理
#define PKT_SYSINFO_REQ       0x30  // 请求系统信息
#define PKT_SYSINFO_RESP      0x31  // 系统信息响应
#define PKT_PROCESS_LIST_REQ  0x32  // 请求进程列表
#define PKT_PROCESS_LIST_RESP 0x33  // 进程列表响应
#define PKT_PROCESS_KILL      0x34  // 结束进程
#define PKT_PROCESS_KILL_RESP 0x35  // 结束进程响应
#define PKT_NETSTAT_REQ       0x36  // 请求网络连接
#define PKT_NETSTAT_RESP      0x37  // 网络连接响应

// 数据包头部
#pragma pack(push, 1)
struct PacketHeader {
    uint32_t magic;      // 0x52415443 (RATC)
    uint8_t  type;
    uint32_t length;     // 实际数据长度
    uint16_t padding;    // 填充长度 (用于流量混淆)
};
#pragma pack(pop)

// 客户端信息
#pragma pack(push, 1)
struct ClientInfoPacket {
    char hostname[128];
    char username[64];
    char os_info[128];
    uint32_t pid;
};
#pragma pack(pop)

// Shell启动参数
#pragma pack(push, 1)
struct ShellStartPacket {
    uint8_t use_memfd;      // 0=正常模式, 1=memfd模式
    char shell_path[256];   // shell路径（如/bin/bash）
    char fake_name[128];    // memfd模式下的伪装进程名
};
#pragma pack(pop)

// 文件块头部（分块传输）
#pragma pack(push, 1)
struct FileChunkHeader {
    uint32_t chunk_id;      // 当前块ID（从0开始）
    uint32_t total_chunks;  // 总块数
    uint32_t chunk_size;    // 当前块大小
    uint64_t file_size;     // 文件总大小
    uint8_t is_upload;      // 0=下载, 1=上传
    // 后面跟随实际数据
};
#pragma pack(pop)

#define CHUNK_SIZE (16 * 1024)  // 每块16KB（避免接收缓冲区溢出）

// 端口转发启动包
#pragma pack(push, 1)
struct PortForwardStartPacket {
    uint32_t tunnel_id;     // 隧道ID（服务端分配）
    uint8_t  type;          // 0=Local Forward（服务端监听）, 1=Remote Forward（客户端监听）
    uint16_t listen_port;   // 监听端口
    char     target_host[256]; // 目标主机
    uint16_t target_port;   // 目标端口
};
#pragma pack(pop)

// 端口转发连接包
#pragma pack(push, 1)
struct PortForwardConnectPacket {
    uint32_t tunnel_id;     // 隧道ID
    uint32_t conn_id;       // 连接ID
};
#pragma pack(pop)

// 端口转发数据包
#pragma pack(push, 1)
struct PortForwardDataPacket {
    uint32_t tunnel_id;     // 隧道ID
    uint32_t conn_id;       // 连接ID
    uint32_t data_len;      // 数据长度
    // 后面跟随实际数据
};
#pragma pack(pop)

// 端口转发关闭包
#pragma pack(push, 1)
struct PortForwardClosePacket {
    uint32_t tunnel_id;     // 隧道ID
    uint32_t conn_id;       // 连接ID
};
#pragma pack(pop)

// SOCKS5代理启动包
#pragma pack(push, 1)
struct Socks5StartPacket {
    uint32_t proxy_id;      // 代理ID
    uint16_t listen_port;   // 监听端口（服务端监听）
};
#pragma pack(pop)

// SOCKS5连接请求包
#pragma pack(push, 1)
struct Socks5ConnectPacket {
    uint32_t proxy_id;      // 代理ID
    uint32_t conn_id;       // 连接ID
    uint8_t  addr_type;     // 地址类型：1=IPv4, 3=域名, 4=IPv6
    char     target_addr[256]; // 目标地址
    uint16_t target_port;   // 目标端口
};
#pragma pack(pop)

// SOCKS5数据包
#pragma pack(push, 1)
struct Socks5DataPacket {
    uint32_t proxy_id;      // 代理ID
    uint32_t conn_id;       // 连接ID
    uint32_t data_len;      // 数据长度
    // 后面跟随实际数据
};
#pragma pack(pop)

// SOCKS5关闭包
#pragma pack(push, 1)
struct Socks5ClosePacket {
    uint32_t proxy_id;      // 代理ID
    uint32_t conn_id;       // 连接ID
};
#pragma pack(pop)

// 系统信息响应包
#pragma pack(push, 1)
struct SysInfoPacket {
    // CPU信息
    uint32_t cpu_cores;           // CPU核心数
    char     cpu_model[128];      // CPU型号
    
    // 内存信息 (KB)
    uint64_t mem_total;           // 总内存
    uint64_t mem_available;       // 可用内存
    uint64_t mem_free;            // 空闲内存
    
    // 磁盘信息 (KB)
    uint64_t disk_total;          // 总磁盘空间
    uint64_t disk_available;      // 可用磁盘空间
    
    // 权限和网络
    uint8_t  is_root;             // 是否root (1=yes, 0=no)
    char     ip_addresses[512];   // 网络接口IP列表 (逗号分隔)
    char     kernel_version[128]; // 内核版本
};
#pragma pack(pop)

// 进程列表项
#pragma pack(push, 1)
struct ProcessItem {
    uint32_t pid;                 // 进程ID
    uint32_t ppid;                // 父进程ID
    char     user[32];            // 用户名
    float    cpu_percent;         // CPU占用率
    float    mem_percent;         // 内存占用率
    char     name[256];           // 进程名/命令行
};
#pragma pack(pop)

// 进程列表响应包 (变长)
#pragma pack(push, 1)
struct ProcessListPacket {
    uint32_t count;               // 进程数量
    // 后面跟随 count 个 ProcessItem
};
#pragma pack(pop)

// 结束进程请求
#pragma pack(push, 1)
struct ProcessKillPacket {
    uint32_t pid;                 // 要结束的进程ID
    uint8_t  signal;              // 信号 (9=SIGKILL, 15=SIGTERM)
};
#pragma pack(pop)

// 结束进程响应
#pragma pack(push, 1)
struct ProcessKillRespPacket {
    uint32_t pid;                 // 进程ID
    uint8_t  success;             // 是否成功 (1=yes, 0=no)
    char     message[256];        // 结果信息
};
#pragma pack(pop)

// 网络连接项
#pragma pack(push, 1)
struct NetStatItem {
    char     proto[8];            // 协议 (tcp/udp)
    char     local_addr[64];      // 本地地址:端口
    char     remote_addr[64];     // 远程地址:端口
    char     state[16];           // 状态 (ESTABLISHED/LISTEN等)
    uint32_t pid;                 // 进程ID
    char     program[128];        // 程序名
};
#pragma pack(pop)

// 网络连接响应包 (变长)
#pragma pack(push, 1)
struct NetStatPacket {
    uint32_t count;               // 连接数量
    // 后面跟随 count 个 NetStatItem
};
#pragma pack(pop)

// 文件权限修改请求
#pragma pack(push, 1)
struct FileChmodPacket {
    char path[512];               // 文件路径
    uint32_t mode;                // 权限（八进制，如0755）
};
#pragma pack(pop)

// 文件权限修改响应
#pragma pack(push, 1)
struct FileChmodRespPacket {
    uint8_t success;              // 是否成功 (1=yes, 0=no)
    char message[256];            // 结果信息
};
#pragma pack(pop)

// 文件时间戳修改请求
#pragma pack(push, 1)
struct FileTouchPacket {
    char path[512];               // 文件路径
    uint64_t atime;               // 访问时间（Unix时间戳）
    uint64_t mtime;               // 修改时间（Unix时间戳）
};
#pragma pack(pop)

// 文件时间戳修改响应
#pragma pack(push, 1)
struct FileTouchRespPacket {
    uint8_t success;              // 是否成功 (1=yes, 0=no)
    char message[256];            // 结果信息
};
#pragma pack(pop)

#endif

