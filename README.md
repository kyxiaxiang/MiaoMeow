# MiaoMeow

> 一个图形化的 Linux 远程管理工具（RAT），无聊时的创作。
> 
> A graphical Linux Remote Administration Tool (RAT) created during spare time.

[English](#english) | [中文](#中文)

## 中文

### 免责声明

**本工具仅供学习和授权测试使用。请勿用于任何非法活动。使用者需对自己的行为负责。**

### 特性

- 友好的图形化界面
- 流量加密保护
- 文件管理（上传/下载/删除）
- 交互式 Shell 终端（半）
- 轻量级设计
- 易于配置和使用

## 界面预览

### 主界面

<img width="1394" height="934" alt="image" src="https://github.com/user-attachments/assets/73ff29fe-fdcb-466a-93ab-49c7a555ed0b" />

### 监听器配置

<img width="1399" height="934" alt="image" src="https://github.com/user-attachments/assets/86755c77-4560-4e49-a2f8-99029b514985" />

**说明：** `Comm key` 是用于流量加密的密钥

### 客户端生成

<img width="1391" height="930" alt="image" src="https://github.com/user-attachments/assets/1961eaa1-c90a-4c2f-a360-c4fc945b3892" />


### 功能演示

#### 终端交互

<img width="1395" height="938" alt="image" src="https://github.com/user-attachments/assets/37b8cb0e-3694-4907-af93-c931bcf29a56" />

<img width="1395" height="927" alt="image" src="https://github.com/user-attachments/assets/437f3396-e492-40b0-a214-68538cf9c01c" />


*支持 Ctrl + C 中断操作*

#### 文件管理

<img width="1393" height="932" alt="image" src="https://github.com/user-attachments/assets/4d6e75f8-d4ef-4a71-98a1-f70e92645d53" />

*支持文件上传、下载和删除操作*


### 功能清单

- [x] 基础远程Shell
- [x] 文件管理系统
- [x] 流量加密
- [x] 图形化界面
- [ ] 进程管理
- [ ] execve 监控规避
- [ ] 反向 SOCKS5 代理
- [ ] 权限持久化
- [ ] 高级流量/静态规避

### 开发路线图

#### 近期计划

- **进程管理** - 远程进程查看和控制
- **监控规避** - 规避基于 execve 等系统调用的监控
- **SOCKS5 代理** - 反向代理功能

#### 长期目标

- **权限持久化** - 自动的权限驻留选项
- **规避升级** - 更高级的流量与静态特征规避

### 贡献

欢迎提交 Issue 和 Pull Request！如果您有任何建议或想法，请随时联系我。

---

## English

### Disclaimer

**This tool is for educational and authorized testing purposes only. Do not use for any illegal activities. Users are responsible for their own actions.**

### Features

- User-friendly graphical interface
- Traffic encryption protection
- File management (upload/download/delete)
- Interactive Shell terminal (partial)
- Lightweight design
- Easy to configure and use

### Screenshots

#### Main Interface
<img width="1394" height="934" alt="image" src="https://github.com/user-attachments/assets/73ff29fe-fdcb-466a-93ab-49c7a555ed0b" />

#### Listener Configuration
<img width="1399" height="934" alt="image" src="https://github.com/user-attachments/assets/86755c77-4560-4e49-a2f8-99029b514985" />


**Note:** `Comm key` is the encryption key for traffic protection

#### Client Generation
<img width="1391" height="930" alt="image" src="https://github.com/user-attachments/assets/b89519d2-49e1-49e5-ac2e-b2013b0c18fe" />


#### Feature Demonstration

##### Terminal Interaction
<img width="1395" height="938" alt="image" src="https://github.com/user-attachments/assets/37b8cb0e-3694-4907-af93-c931bcf29a56" />


<img width="1395" height="927" alt="image" src="https://github.com/user-attachments/assets/437f3396-e492-40b0-a214-68538cf9c01c" />

*Supports Ctrl + C interrupt operations*

##### File Management
<img width="1393" height="932" alt="image" src="https://github.com/user-attachments/assets/4d6e75f8-d4ef-4a71-98a1-f70e92645d53" />


*Supports file upload, download, and delete operations*

### Feature Checklist

- [x] Basic remote Shell
- [x] File management system
- [x] Traffic encryption
- [x] Graphical interface
- [ ] Process management
- [ ] execve monitoring evasion
- [ ] Reverse SOCKS5 proxy
- [ ] Privilege persistence
- [ ] Advanced traffic/static evasion

### Roadmap

#### Short-term Plans

- **Process Management** - Remote process viewing and control
- **Monitoring Evasion** - Evade monitoring based on execve and other system calls
- **SOCKS5 Proxy** - Reverse proxy functionality

#### Long-term Goals

- **Privilege Persistence** - Automatic privilege persistence options
- **Evasion Upgrade** - Advanced traffic and static signature evasion

### Contributing

Welcome to submit Issues and Pull Requests! If you have any suggestions or ideas, please feel free to contact me.
