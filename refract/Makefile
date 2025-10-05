UNAME_S := $(shell uname -s)

TARGET := priv/refract_nif.so
SRC := c_src/refract_nif.c

.PHONY: all clean

ifeq ($(UNAME_S),Linux)
CC ?= cc
ERL_INCLUDE_DIR ?= $(shell erl -noshell -eval 'io:format("~s/erts-~s/include", [code:root_dir(), erlang:system_info(version)]), halt().')

PKG_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
PKG_LIBS := $(shell pkg-config --libs libbpf 2>/dev/null)
ifeq ($(strip $(PKG_LIBS)),)
PKG_LIBS := -lbpf
endif

CFLAGS_COMMON := -std=c11 -O2 -fPIC -Wall -Wextra -Werror -I$(ERL_INCLUDE_DIR) $(PKG_CFLAGS)
LDFLAGS_COMMON := -shared $(PKG_LIBS)

all: $(TARGET)

$(TARGET): $(SRC)
	@mkdir -p priv
	$(CC) $(CFLAGS_COMMON) $(CFLAGS) -o $@ $< $(LDFLAGS_COMMON) $(LDFLAGS)
else
all:
	@echo "Skipping $(TARGET) build on $(UNAME_S) (Linux-only libbpf NIF)"
endif

clean:
	rm -f $(TARGET)
