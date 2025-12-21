#ifndef FILE_MANAGER_H
#define FILE_MANAGER_H

#include <string>
#include <vector>
#include <sstream>
#include <filesystem>

namespace fs = std::filesystem;

struct FileEntry {
    std::string name;
    bool is_dir;
    uint64_t size;
    std::string permissions;
    std::string modified_time;
    
    FileEntry() : is_dir(false), size(0) {}
};

// 解析文件列表输出
inline std::vector<FileEntry> ParseLsOutput(const std::string& output) {
    std::vector<FileEntry> entries;
    std::istringstream iss(output);
    std::string line;
    
    while (std::getline(iss, line)) {
        if (line.empty() || line.find("total") == 0) continue;
        
        // 客户端输出格式: drwxr-xr-x 2 owner group 4.0K Dec 9 07:54 filename
        // 注意：时间是一个完整字段 "Dec 9 07:54"
        // 字段:  perm links owner group size time filename
        // 索引:  0    1     2     3     4    5    6+
        
        std::istringstream line_stream(line);
        std::vector<std::string> fields;
        std::string field;
        
        // 读取所有字段
        while (line_stream >> field) {
            fields.push_back(field);
        }
        
        if (fields.size() < 9) continue; // 至少需要9个字段（时间包含3个空格分隔的部分）
        
        FileEntry entry;
        entry.permissions = fields[0];
        entry.is_dir = (entry.permissions[0] == 'd');
        
        // 字段分布：
        // 0: perm, 1: links, 2: owner, 3: group, 4: size
        // 5: month, 6: day, 7: time, 8+: filename
        
        // 解析大小（字段4）
        std::string size_str = fields[4];
        if (size_str.back() == 'K') {
            entry.size = (uint64_t)(std::stod(size_str.substr(0, size_str.length()-1)) * 1024);
        } else if (size_str.back() == 'M') {
            entry.size = (uint64_t)(std::stod(size_str.substr(0, size_str.length()-1)) * 1024 * 1024);
        } else if (size_str.back() == 'G') {
            entry.size = (uint64_t)(std::stod(size_str.substr(0, size_str.length()-1)) * 1024 * 1024 * 1024);
        } else {
            try {
                entry.size = std::stoull(size_str);
            } catch (...) {
                entry.size = 0;
            }
        }
        
        // 时间信息：字段5+6+7
        entry.modified_time = fields[5] + " " + fields[6] + " " + fields[7];
        
        // 文件名：字段8及以后（可能包含空格）
        // 从原始行中提取第9个字段（索引8）开始的所有内容
        int field_idx = 0;
        size_t pos = 0;
        bool in_space = true;
        
        for (size_t i = 0; i < line.length(); ++i) {
            bool is_space = (line[i] == ' ' || line[i] == '\t');
            
            if (in_space && !is_space) {
                // 进入新字段
                if (field_idx == 8) {
                    pos = i;
                    break;
                }
                field_idx++;
                in_space = false;
            } else if (!in_space && is_space) {
                // 离开字段
                in_space = true;
            }
        }
        
        if (pos > 0 && pos < line.length()) {
            entry.name = line.substr(pos);
            // 去除尾部空白
            size_t end = entry.name.find_last_not_of(" \t\r\n");
            if (end != std::string::npos) {
                entry.name = entry.name.substr(0, end + 1);
            }
        }
        
        if (!entry.name.empty()) {
            entries.push_back(entry);
        }
    }
    
    return entries;
}

// 获取本地文件列表
inline std::vector<FileEntry> GetLocalFiles(const std::string& path) {
    std::vector<FileEntry> entries;
    
    try {
        for (const auto& entry : fs::directory_iterator(path)) {
            FileEntry fe;
            fe.name = entry.path().filename().string();
            fe.is_dir = entry.is_directory();
            
            if (!fe.is_dir) {
                fe.size = entry.file_size();
            } else {
                fe.size = 0;
            }
            
            fe.permissions = fe.is_dir ? "drwxr-xr-x" : "-rw-r--r--";
            fe.modified_time = "";
            
            entries.push_back(fe);
        }
    } catch (...) {
        // 忽略错误
    }
    
    return entries;
}

#endif

