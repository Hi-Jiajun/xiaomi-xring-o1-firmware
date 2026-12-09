# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for isp-overlay (libxring_isp_ovl static/shared + xring-isp-ovl-ctl)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build

HDRS := include/xring_isp_ovl.h include/xring_isp_io.h \
        include/xring_isp_preset.h include/xring_isp_r82.h
LIB_SRCS := src/xring_isp_io.c src/xring_isp_preset.c src/xring_isp_r82.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ  := $(BUILD_DIR)/xring_isp_ctl_main.o
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxring_isp_ovl.a $(BUILD_DIR)/libxring_isp_ovl.so $(BUILD_DIR)/xring-isp-ovl-ctl

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxring_isp_ovl.a: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(LIB_OBJS)

$(BUILD_DIR)/libxring_isp_ovl.so: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxring_isp_ovl.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(LIB_OBJS) -o $@

$(BUILD_DIR)/xring-isp-ovl-ctl: $(CLI_OBJ) $(BUILD_DIR)/libxring_isp_ovl.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(CLI_OBJ) $(BUILD_DIR)/libxring_isp_ovl.a -o $@

test: $(BUILD_DIR)/libxring_isp_ovl.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_isp_ovl_unit.c $(BUILD_DIR)/libxring_isp_ovl.a -lm -o $(BUILD_DIR)/test_isp_ovl_unit
	$(BUILD_DIR)/test_isp_ovl_unit $(BUILD_DIR)/ut_tmp

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/libxring_isp_ovl.a $(BUILD_DIR)/libxring_isp_ovl.so \
	       $(BUILD_DIR)/xring-isp-ovl-ctl $(BUILD_DIR)/test_isp_ovl_unit
