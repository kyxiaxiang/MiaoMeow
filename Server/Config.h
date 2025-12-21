#ifndef CONFIG_H
#define CONFIG_H

#include <string>
#include <map>
#include <vector>
#include <fstream>
#include <sstream>
#include <filesystem>

namespace fs = std::filesystem;

// INI配置文件管理
class Config {
private:
    std::map<std::string, std::map<std::string, std::string>> data;
    std::string filename;

public:
    Config(const std::string& file) : filename(file) {
        Load();
    }

    // 读取配置
    bool Load() {
        data.clear();
        std::ifstream file(filename);
        if (!file.is_open()) return false;

        std::string line, section;
        while (std::getline(file, line)) {
            // 去除前后空格
            line.erase(0, line.find_first_not_of(" \t\r\n"));
            line.erase(line.find_last_not_of(" \t\r\n") + 1);

            if (line.empty() || line[0] == ';' || line[0] == '#') continue;

            // Section
            if (line[0] == '[' && line[line.length() - 1] == ']') {
                section = line.substr(1, line.length() - 2);
                continue;
            }

            // Key=Value
            size_t pos = line.find('=');
            if (pos != std::string::npos) {
                std::string key = line.substr(0, pos);
                std::string value = line.substr(pos + 1);
                // 去除key和value的空格
                key.erase(key.find_last_not_of(" \t") + 1);
                value.erase(0, value.find_first_not_of(" \t"));
                data[section][key] = value;
            }
        }
        file.close();
        return true;
    }

    // 保存配置
    bool Save() {
        std::ofstream file(filename);
        if (!file.is_open()) return false;

        for (const auto& section : data) {
            file << "[" << section.first << "]" << std::endl;
            for (const auto& kv : section.second) {
                file << kv.first << "=" << kv.second << std::endl;
            }
            file << std::endl;
        }
        file.close();
        return true;
    }

    // 读取值
    std::string Get(const std::string& section, const std::string& key, const std::string& default_val = "") {
        if (data.find(section) != data.end() && data[section].find(key) != data[section].end()) {
            return data[section][key];
        }
        return default_val;
    }

    int GetInt(const std::string& section, const std::string& key, int default_val = 0) {
        std::string val = Get(section, key);
        if (val.empty()) return default_val;
        try {
            return std::stoi(val);
        } catch (...) {
            return default_val;
        }
    }

    // 设置值
    void Set(const std::string& section, const std::string& key, const std::string& value) {
        data[section][key] = value;
    }

    void SetInt(const std::string& section, const std::string& key, int value) {
        data[section][key] = std::to_string(value);
    }

    // 获取所有section
    std::vector<std::string> GetSections() {
        std::vector<std::string> sections;
        for (const auto& s : data) {
            sections.push_back(s.first);
        }
        return sections;
    }

    // 获取section中所有key
    std::vector<std::string> GetKeys(const std::string& section) {
        std::vector<std::string> keys;
        if (data.find(section) != data.end()) {
            for (const auto& kv : data[section]) {
                keys.push_back(kv.first);
            }
        }
        return keys;
    }

    // 删除section
    void DeleteSection(const std::string& section) {
        data.erase(section);
    }

    // 删除key
    void DeleteKey(const std::string& section, const std::string& key) {
        if (data.find(section) != data.end()) {
            data[section].erase(key);
        }
    }
};

#endif // CONFIG_H

