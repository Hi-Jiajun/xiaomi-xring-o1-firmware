# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for vdsp-xrp (libxring_vdsp_xrp static/shared + xring-vdsp-ctl)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build

HDRS := include/xring_vdsp_xrp.h include/xring_vdsp_io.h \
        include/xring_vdsp_lut3d.h include/xring_vdsp_plugin.h \
        include/xring_vdsp_uapi.h include/xring_vdsp_dev.h include/xring_rpmsg.h
LIB_SRCS := src/xring_vdsp_io.c src/xring_vdsp_lut3d.c \
            src/xring_vdsp_plugin.c src/xring_vdsp_dev.c src/xring_rpmsg.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ  := $(BUILD_DIR)/xring_vdsp_ctl_main.o
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxring_vdsp_xrp.a $(BUILD_DIR)/libxring_vdsp_xrp.so $(BUILD_DIR)/xring-vdsp-ctl

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxring_vdsp_xrp.a: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(LIB_OBJS)

$(BUILD_DIR)/libxring_vdsp_xrp.so: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxring_vdsp_xrp.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(LIB_OBJS) -o $@

$(BUILD_DIR)/xring-vdsp-ctl: $(CLI_OBJ) $(BUILD_DIR)/libxring_vdsp_xrp.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(CLI_OBJ) $(BUILD_DIR)/libxring_vdsp_xrp.a -o $@

test: $(BUILD_DIR)/libxring_vdsp_xrp.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Iplugin_templates/include \
		-Dxring_vdsp_plugin_get_desc=xring_vdsp_denoise_get_desc \
		-Dxring_vdsp_plugin_exec=xring_vdsp_denoise_exec \
		-c plugin_templates/denoise_3x3_plugin.c -o $(BUILD_DIR)/denoise_3x3_ut.o
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) -Iplugin_templates/include \
		tests/test_vdsp_xrp_unit.c plugin_templates/lut3d_plugin.c $(BUILD_DIR)/denoise_3x3_ut.o $(BUILD_DIR)/libxring_vdsp_xrp.a -lm -o $(BUILD_DIR)/test_vdsp_xrp_unit
	$(BUILD_DIR)/test_vdsp_xrp_unit $(BUILD_DIR)/ut_tmp

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/libxring_vdsp_xrp.a $(BUILD_DIR)/libxring_vdsp_xrp.so \
	       $(BUILD_DIR)/xring-vdsp-ctl $(BUILD_DIR)/test_vdsp_xrp_unit
