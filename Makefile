# Standalone Bedcode Makefile
# Builds independently with zero libpcap or Bedrock dependencies.

CC      := gcc
AR      := ar
INSTALL := install
PREFIX  ?= /usr/local
LIBDIR  ?= $(PREFIX)/lib
INCDIR  ?= $(PREFIX)/include
DATADIR ?= $(PREFIX)/share/bedcode
PCDIR   ?= $(LIBDIR)/pkgconfig

VERSION   := 0.1.0
SOVERSION := 0

CFLAGS   := -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude -Isrc
PICFLAGS := -fPIC

BUILD_DIR := build
BIN_DIR   := bin

SRCS := src/bedcode.c \
        src/decode_l2.c \
        src/decode_wifi.c \
        src/decode_eapol.c \
        src/decode_l3.c \
        src/decode_l4.c \
        src/decode_l7.c \
        src/bedins_parse.c \
        src/bedins_engine.c

OBJS     := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRCS))
PIC_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/pic/%.o,$(SRCS))

STATIC_LIB := $(BUILD_DIR)/libbedcode.a
SHARED_LIB := $(BUILD_DIR)/libbedcode.so.$(VERSION)
SHARED_MAJ := $(BUILD_DIR)/libbedcode.so.$(SOVERSION)
SHARED_SO  := $(BUILD_DIR)/libbedcode.so
PC_FILE    := $(BUILD_DIR)/bedcode.pc

BEDCODE_CLI := $(BIN_DIR)/bedcode
EX_BEDINS   := $(BIN_DIR)/bedins_cli
EX_DECODE   := $(BIN_DIR)/decode_raw
TEST_CODE   := $(BIN_DIR)/test_bedcode
TEST_INS    := $(BIN_DIR)/test_bedins

.PHONY: all static shared examples cli test install uninstall clean

all: static cli examples test

static: $(STATIC_LIB) $(PC_FILE)

shared: $(SHARED_LIB) $(PC_FILE)

cli: $(BEDCODE_CLI)

examples: $(EX_BEDINS) $(EX_DECODE)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

$(BUILD_DIR)/%.o: src/%.c include/bedcode.h include/bedins.h src/decode_internal.h src/bedins_ast.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/pic/%.o: src/%.c include/bedcode.h include/bedins.h src/decode_internal.h src/bedins_ast.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(PICFLAGS) -c $< -o $@

$(STATIC_LIB): $(OBJS)
	$(AR) rcs $@ $^

$(SHARED_LIB): $(PIC_OBJS)
	$(CC) -shared -Wl,-soname,libbedcode.so.$(SOVERSION) $(PIC_OBJS) -o $@
	ln -sf libbedcode.so.$(VERSION) $(SHARED_MAJ)
	ln -sf libbedcode.so.$(SOVERSION) $(SHARED_SO)

$(PC_FILE): bedcode.pc.in | $(BUILD_DIR)
	sed -e 's|@PREFIX@|$(PREFIX)|g' \
	    -e 's|@LIBDIR@|$(LIBDIR)|g' \
	    -e 's|@INCDIR@|$(INCDIR)|g' \
	    -e 's|@VERSION@|$(VERSION)|g' $< > $@

$(BEDCODE_CLI): examples/bedcode_cli.c $(STATIC_LIB) include/bedins.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@

$(EX_BEDINS): examples/bedins_cli.c $(STATIC_LIB) include/bedins.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@

$(EX_DECODE): examples/decode_raw.c $(STATIC_LIB) include/bedcode.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@

$(TEST_CODE): tests/test_bedcode.c $(STATIC_LIB) include/bedcode.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@

$(TEST_INS): tests/test_bedins.c $(STATIC_LIB) include/bedins.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@

test: $(TEST_CODE) $(TEST_INS)
	./$(TEST_CODE)
	./$(TEST_INS)

install: static shared cli
	$(INSTALL) -d $(DESTDIR)$(INCDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR) $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(DATADIR)
	$(INSTALL) -m 644 include/bedcode.h $(DESTDIR)$(INCDIR)/bedcode.h
	$(INSTALL) -m 644 include/bedins.h $(DESTDIR)$(INCDIR)/bedins.h
	$(INSTALL) -m 644 $(STATIC_LIB) $(DESTDIR)$(LIBDIR)/libbedcode.a
	$(INSTALL) -m 755 $(SHARED_LIB) $(DESTDIR)$(LIBDIR)/libbedcode.so.$(VERSION)
	ln -sf libbedcode.so.$(VERSION) $(DESTDIR)$(LIBDIR)/libbedcode.so.$(SOVERSION)
	ln -sf libbedcode.so.$(SOVERSION) $(DESTDIR)$(LIBDIR)/libbedcode.so
	$(INSTALL) -m 644 $(PC_FILE) $(DESTDIR)$(PCDIR)/bedcode.pc
	$(INSTALL) -m 755 $(BEDCODE_CLI) $(DESTDIR)$(PREFIX)/bin/bedcode
	cp -r bedins_lib $(DESTDIR)$(DATADIR)/bedins_lib

uninstall:
	rm -f $(DESTDIR)$(INCDIR)/bedcode.h \
	      $(DESTDIR)$(INCDIR)/bedins.h \
	      $(DESTDIR)$(LIBDIR)/libbedcode.a \
	      $(DESTDIR)$(LIBDIR)/libbedcode.so \
	      $(DESTDIR)$(LIBDIR)/libbedcode.so.$(SOVERSION) \
	      $(DESTDIR)$(LIBDIR)/libbedcode.so.$(VERSION) \
	      $(DESTDIR)$(PCDIR)/bedcode.pc \
	      $(DESTDIR)$(PREFIX)/bin/bedcode
	rm -rf $(DESTDIR)$(DATADIR)

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
