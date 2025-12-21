#!/bin/bash

set -e

# 所有 musl.cc 工具链包列表
pkgs=(
aarch64-linux-musl-cross.tgz
i686-linux-musl-cross.tgz
mips-linux-musl-cross.tgz
mips64-linux-musl-cross.tgz
x86_64-linux-musl-cross.tgz
)

# 下载 + 解压
for pkg in "${pkgs[@]}"; do
    echo "[*] Downloading $pkg"
    wget -q https://musl.cc/$pkg -O $pkg

    echo "[*] Extracting $pkg -> /opt"
    sudo tar -xzf $pkg -C /opt

    # 添加到 PATH
    toolchain_dir=${pkg%.tgz}
    echo "export PATH=\"/opt/$toolchain_dir/bin:\$PATH\"" >> ~/.bashrc
done

echo "[*] Reloading ~/.bashrc"
source ~/.bashrc

echo "[✔] 所有 musl-cross 工具链已完成安装并加入 PATH"

