# Standalone Trail Makefile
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

CFLAGS   := -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude -Isrc/core -Isrc/bedins
PICFLAGS := -fPIC

BUILD_DIR := build
BIN_DIR   := bin

SRCS := src/core/format.c \
        src/core/link.c \
        src/core/fields.c \
        src/core/dispatch.c \
        src/l2/ethernet.c \
        src/l2/linux_sll.c \
        src/l2/arp.c \
        src/bus/dbus.c \
        src/bt/bluetooth.c \
        src/wifi/radiotap.c \
        src/wifi/ieee80211_ies.c \
        src/wifi/ieee80211.c \
        src/eapol/eapol.c \
        src/eapol/eap.c \
        src/eapol/eapol_key.c \
        src/l3/ipv4.c \
        src/l3/ipv6.c \
        src/l4/tcp.c \
        src/l4/udp.c \
        src/l4/icmp.c \
        src/l4/icmpv6.c \
        src/l4/igmp.c \
        src/l7/dns.c \
        src/l7/dhcp.c \
        src/l7/ntp.c \
        src/l7/http.c \
        src/l7/tls.c \
        src/l7/text_protos.c \
        src/l7/dispatch_l7.c \
        src/bedins/lexer.c \
        src/bedins/parse_expr.c \
        src/bedins/parse_stmt.c \
        src/bedins/parse_file.c \
        src/bedins/jbuf.c \
        src/bedins/rt_vars.c \
        src/bedins/rt_tree.c \
        src/bedins/exec.c \
        src/bedins/fetch.c \
        src/bedins/index.c \
        src/bedins/encode_value.c \
        src/bedins/schema_json.c \
        src/bedins/build_packet.c \
        src/bedins/api.c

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

$(BUILD_DIR)/%.o: src/%.c include/bedcode.h include/bedins.h src/core/decode_internal.h src/bedins/bedins_ast.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/pic/%.o: src/%.c include/bedcode.h include/bedins.h src/core/decode_internal.h src/bedins/bedins_ast.h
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
	cp -r trs_lib $(DESTDIR)$(DATADIR)/trs_lib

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
