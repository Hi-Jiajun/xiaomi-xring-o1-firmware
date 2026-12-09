# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for cirrus-csdsp (libxring_csdsp static/shared + xring-csdsp-ctl)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build

HDRS := include/xring_csdsp.h include/xring_csdsp_format.h include/xring_csdsp_math.h \
        include/xring_csdsp_io.h include/xring_csdsp_cs35l43.h include/xring_csdsp_cs40l26.h
LIB_SRCS := src/xring_csdsp_math.c src/xring_csdsp_io.c src/xring_csdsp_format.c \
            src/xring_csdsp_cs35l43.c src/xring_csdsp_cs40l26.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ  := $(BUILD_DIR)/xring_csdsp_ctl_main.o
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxring_csdsp.a $(BUILD_DIR)/libxring_csdsp.so $(BUILD_DIR)/xring-csdsp-ctl

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxring_csdsp.a: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(LIB_OBJS)

$(BUILD_DIR)/libxring_csdsp.so: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxring_csdsp.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(LIB_OBJS) -o $@

$(BUILD_DIR)/xring-csdsp-ctl: $(CLI_OBJ) $(BUILD_DIR)/libxring_csdsp.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(CLI_OBJ) $(BUILD_DIR)/libxring_csdsp.a -o $@

test: $(BUILD_DIR)/libxring_csdsp.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_csdsp_unit.c $(BUILD_DIR)/libxring_csdsp.a -lm -o $(BUILD_DIR)/test_csdsp_unit
	$(BUILD_DIR)/test_csdsp_unit $(BUILD_DIR)/ut_tmp

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/libxring_csdsp.a $(BUILD_DIR)/libxring_csdsp.so \
	       $(BUILD_DIR)/xring-csdsp-ctl $(BUILD_DIR)/test_csdsp_unit
