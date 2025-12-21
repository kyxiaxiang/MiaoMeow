#ifndef CLIENT_BUILDER_H
#define CLIENT_BUILDER_H

#include "rc4.h"
#include "resource.h"
#include <windows.h>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <cstring>
#include <ctime>
#include <cstdint>
#include <map>
#include <algorithm>

namespace fs = std::filesystem;

class ClientBuilder {
public:
    // 架构到资源ID的映射
    static std::map<std::string, int> GetArchResourceMap() {
        static std::map<std::string, int> arch_map = {
            {"x86_64", IDR_CLIENT_X86_64},
            {"aarch64", IDR_CLIENT_AARCH64},
            {"i686", IDR_CLIENT_I686},
            {"mips", IDR_CLIENT_MIPS},
            {"mips64", IDR_CLIENT_MIPS64}
        };
        return arch_map;
    }
    
    // 从资源加载客户端模板
    static bool LoadClientFromResource(const std::string& arch, std::vector<uint8_t>& data, std::string& error_msg) {
        auto arch_map = GetArchResourceMap();
        auto it = arch_map.find(arch);
        if (it == arch_map.end()) {
            error_msg = "Unknown architecture: " + arch;
            return false;
        }
        
        int resource_id = it->second;
        
        // 查找资源
        HRSRC hRes = FindResource(NULL, MAKEINTRESOURCE(resource_id), RT_RCDATA);
        if (!hRes) {
            error_msg = "Cannot find resource for arch: " + arch;
            return false;
        }
        
        // 加载资源
        HGLOBAL hData = LoadResource(NULL, hRes);
        if (!hData) {
            error_msg = "Cannot load resource for arch: " + arch;
            return false;
        }
        
        // 获取资源大小和指针
        DWORD size = SizeofResource(NULL, hRes);
        void* ptr = LockResource(hData);
        if (!ptr || size == 0) {
            error_msg = "Resource is empty for arch: " + arch;
            return false;
        }
        
        // 复制到vector
        data.resize(size);
        memcpy(data.data(), ptr, size);
        
        return true;
    }
    
    // Patch客户端（从内存数据）
    static bool PatchClientFromMemory(const std::vector<uint8_t>& input_data,
                                     const std::string& output_path,
                                     const std::string& server_ip,
                                     const std::string& server_port,
                                     const std::string& key,
                                     const std::string& procname,
                                     int retry_min,
                                     int retry_max,
                                     std::string& error_msg) {
        try {
            std::vector<uint8_t> data = input_data; // 复制一份
            
            if (data.empty()) {
                error_msg = "Input data is empty";
                return false;
            }
            
            // 构造配置字符串: SERVER1|SERVER2:KEY:PROCNAME:RETRY_MIN:RETRY_MAX
            // 注意：这里server_ip可能包含多个服务器，用|分隔
            std::string config = server_ip + ":" + server_port + ":" + key + ":" + procname + 
                               ":" + std::to_string(retry_min) + ":" + std::to_string(retry_max);
            
            if (config.length() > 1023) {
                error_msg = "Config too long (max 1023 bytes)";
                return false;
            }
            
            // 生成随机16字节RC4密钥
            uint8_t random_rc4_key[16];
            srand((unsigned int)(time(NULL) ^ (uintptr_t)&data));
            for (int i = 0; i < 16; i++) {
                random_rc4_key[i] = rand() % 256;
            }
            
            // 填充到1024字节并补零
            uint8_t config_padded[1024];
            memset(config_padded, 0, 1024);
            memcpy(config_padded, config.c_str(), config.length());
            
            // RC4加密（使用随机密钥）
            uint8_t encrypted[1024];
            rc4_crypt(random_rc4_key, 16, config_padded, encrypted, 1024);
            
            // 查找占位符 (1023字符 + \0 = 1024字节)
            const char placeholder[1024] = 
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
            
            // 搜索占位符
            size_t pos = std::string::npos;
            for (size_t i = 0; i <= data.size() - 1024; i++) {
                if (memcmp(data.data() + i, placeholder, 1024) == 0) {
                    pos = i;
                    break;
                }
            }
            
            if (pos == std::string::npos) {
                error_msg = "Cannot find config placeholder in binary";
                return false;
            }
            
            // 替换配置
            memcpy(data.data() + pos, encrypted, 1024);
            
            // 查找并替换RC4_KEY占位符
            const uint8_t rc4_key_placeholder[16] = {
                'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X',
                'Y', 'Y', 'Y', 'Y', 'Y', 'Y', 'Y', 'Y'
            };
            
            size_t key_pos = std::string::npos;
            for (size_t i = 0; i <= data.size() - 16; i++) {
                if (memcmp(data.data() + i, rc4_key_placeholder, 16) == 0) {
                    key_pos = i;
                    break;
                }
            }
            
            if (key_pos == std::string::npos) {
                error_msg = "Cannot find RC4_KEY placeholder in binary";
                return false;
            }
            
            // 替换RC4密钥
            memcpy(data.data() + key_pos, random_rc4_key, 16);
            
            // 写入输出文件
            std::ofstream output(output_path, std::ios::binary);
            if (!output) {
                error_msg = "Cannot open output file: " + output_path;
                return false;
            }
            
            output.write((char*)data.data(), data.size());
            output.close();
            
            return true;
            
        } catch (const std::exception& e) {
            error_msg = std::string("Exception: ") + e.what();
            return false;
        }
    }
    // Patch客户端（从架构名）
    static bool PatchClient(const std::string& arch, 
                           const std::string& output_path,
                           const std::string& server_ip,
                           const std::string& server_port,
                           const std::string& key,
                           const std::string& procname,
                           int retry_min,
                           int retry_max,
                           std::string& error_msg) {
        // 从资源加载客户端模板
        std::vector<uint8_t> template_data;
        if (!LoadClientFromResource(arch, template_data, error_msg)) {
            return false;
        }
        
        // Patch并保存
        return PatchClientFromMemory(template_data, output_path, server_ip, server_port, key, procname, retry_min, retry_max, error_msg);
    }
    
    // 获取服务端exe所在目录（Windows）
    static std::string GetExeDirectory() {
        wchar_t path[MAX_PATH];
        GetModuleFileNameW(NULL, path, MAX_PATH);
        fs::path exe_path(path);
        return exe_path.parent_path().string();
    }
    
    // 列出所有可用的架构（从内嵌资源）
    static std::vector<std::string> ListArchs() {
        std::vector<std::string> archs;
        auto arch_map = GetArchResourceMap();
        for (const auto& pair : arch_map) {
            archs.push_back(pair.first);
        }
        // 按名称排序
        std::sort(archs.begin(), archs.end());
        return archs;
    }
};

#endif // CLIENT_BUILDER_H

