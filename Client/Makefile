# ================================
#   Multi-arch MUSL Cross Build
# ================================

ARCHS = x86_64 aarch64 i686 mips mips64

# 编译器
CXX_x86_64 = x86_64-linux-musl-c++
CXX_aarch64 = aarch64-linux-musl-c++
CXX_i686 = i686-linux-musl-c++
CXX_mips = mips-linux-musl-c++
CXX_mips64 = mips64-linux-musl-c++

# 对应架构的strip
STRIP_x86_64 = x86_64-linux-musl-strip
STRIP_aarch64 = aarch64-linux-musl-strip
STRIP_i686 = i686-linux-musl-strip
STRIP_mips = mips-linux-musl-strip
STRIP_mips64 = mips64-linux-musl-strip

CXXFLAGS = -Wall -O2 -static
TARGET_PREFIX = client-

all: $(ARCHS:%=build-%)

build-%:
	@echo ""
	@echo "===== Building for ARCH: $* ====="
	$($(shell echo CXX_$*)) $(CXXFLAGS) client.cpp -o $(TARGET_PREFIX)$*
	$($(shell echo STRIP_$*)) $(TARGET_PREFIX)$*
	@echo "Build OK: $(TARGET_PREFIX)$*"
	@ls -lh $(TARGET_PREFIX)$*
	@echo ""

clean:
	rm -f $(TARGET_PREFIX)*

.PHONY: all clean
