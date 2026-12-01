UNAME_S := $(shell uname -s)

PRIV_DIR := $(if $(MIX_APP_PATH),$(MIX_APP_PATH)/priv,priv)
TARGET := $(PRIV_DIR)/refract_nif.so
SRC := c_src/refract_nif.c

.PHONY: all clean

ifeq ($(UNAME_S),Linux)
CC ?= cc
ERTS_INCLUDE_DIR ?= $(shell erl -noshell -eval 'io:format("~s/erts-~s/include", [code:root_dir(), erlang:system_info(version)]), halt().')

ifdef LIBBPF_STATIC_DIR
LIBBPF_CFLAGS := -I$(LIBBPF_STATIC_DIR)/include
LIBBPF_A := $(firstword $(wildcard $(LIBBPF_STATIC_DIR)/lib64/libbpf.a $(LIBBPF_STATIC_DIR)/lib/libbpf.a))
LIBBPF_LIBS := $(LIBBPF_A) -lelf -lz
else
LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LIBS := $(shell pkg-config --libs libbpf 2>/dev/null)
ifeq ($(strip $(LIBBPF_LIBS)),)
LIBBPF_LIBS := -lbpf
endif
endif

CFLAGS_COMMON := -std=c11 -O2 -fPIC -Wall -Wextra -I$(ERTS_INCLUDE_DIR) $(LIBBPF_CFLAGS)
LDFLAGS_COMMON := -shared

all: $(TARGET)

$(TARGET): $(SRC)
	@mkdir -p $(PRIV_DIR)
	$(CC) $(CFLAGS_COMMON) $(CFLAGS) -o $@ $< $(LDFLAGS_COMMON) $(LDFLAGS) $(LIBBPF_LIBS)
else
all:
	@echo "Skipping $(TARGET) build on $(UNAME_S) (Linux-only libbpf NIF)"
endif

clean:
	rm -f $(TARGET) priv/refract_nif.so
