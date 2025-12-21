#ifndef ANSI_FILTER_H
#define ANSI_FILTER_H

#include <string>
#include <cstring>

// 移除ANSI转义序列
inline std::string StripAnsiCodes(const std::string& input) {
    std::string output;
    output.reserve(input.size());
    
    bool in_escape = false;
    
    for (size_t i = 0; i < input.size(); i++) {
        char c = input[i];
        
        if (c == '\x1b') {
            // ESC字符，开始转义序列
            in_escape = true;
            
            // 检查是否是CSI序列 (ESC [)
            if (i + 1 < input.size() && input[i + 1] == '[') {
                i++; // 跳过 '['
                // 跳过直到找到终止字符 (A-Za-z)
                while (i + 1 < input.size()) {
                    i++;
                    char next = input[i];
                    if ((next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z')) {
                        break;
                    }
                }
                in_escape = false;
            }
            continue;
        }
        
        if (in_escape) {
            // 跳过转义序列中的字符
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
                in_escape = false;
            }
            continue;
        }
        
        // 保留可打印字符和常见控制字符
        if (c >= 32 || c == '\n' || c == '\r' || c == '\t' || c == '\b') {
            output += c;
        }
    }
    
    return output;
}

// 处理回车和退格
inline std::string ProcessControlChars(const std::string& input) {
    std::string result;
    std::string current_line;
    
    for (size_t i = 0; i < input.size(); i++) {
        char c = input[i];
        
        if (c == '\r') {
            // 回车：回到行首
            if (i + 1 < input.size() && input[i + 1] == '\n') {
                // \r\n - 新行
                result += current_line + '\n';
                current_line.clear();
                i++; // 跳过\n
            } else {
                // 单独的\r - 覆盖当前行（清空）
                current_line.clear();
            }
        } else if (c == '\n') {
            result += current_line + '\n';
            current_line.clear();
        } else if (c == '\b' || c == '\x7f') {
            // 退格/删除
            if (!current_line.empty()) {
                current_line.pop_back();
            }
        } else if (c >= 32 || c == '\t') {
            // 可打印字符或制表符
            current_line += c;
        }
    }
    
    result += current_line;
    return result;
}

// 清理输出，保留基本格式
inline std::string CleanTerminalOutput(const std::string& input) {
    // 先移除ANSI序列
    std::string stripped = StripAnsiCodes(input);
    // 然后处理控制字符
    return ProcessControlChars(stripped);
}

#endif

