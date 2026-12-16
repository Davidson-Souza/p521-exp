CC ?= cc
AR ?= ar
MSAN_CC ?= clang
BACKEND ?= 58
WINDOW_G ?= 6
WINDOW_P ?= 5
BUILD ?= build/$(BACKEND)-g$(WINDOW_G)-p$(WINDOW_P)
CFLAGS ?= -O3 -g -std=c99 -Wall -Wextra -Wshadow -Wstrict-prototypes
override CPPFLAGS += -Iinclude -Isrc -DP521_WINDOW_G=$(WINDOW_G) -DP521_WINDOW_P=$(WINDOW_P)
LDLIBS_TEST = $(shell pkg-config --libs libcrypto)
ifeq ($(BACKEND),29)
override CPPFLAGS += -DP521_FIELD_29
else ifneq ($(BACKEND),58)
$(error BACKEND must be 58 or 29)
endif
HEADERS := $(wildcard src/*.h) include/p521.h
SCHEME_TESTS := test_hash test_secret test_protocol test_signatures test_bip32 test_elligatorsquared

.PHONY: all check check-secret-flow bench granular compare clean
all: $(BUILD)/libp521.a $(BUILD)/bench $(BUILD)/granular

$(BUILD):
	mkdir -p $@

$(BUILD)/p521.o: src/p521.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/libp521.a: $(BUILD)/p521.o
	$(AR) rcs $@ $<

$(BUILD)/test_field: tests/test_field.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) $(LDLIBS_TEST) -o $@

$(BUILD)/test_scalar: tests/test_scalar.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) $(LDLIBS_TEST) -o $@

$(BUILD)/test_wnaf: tests/test_wnaf.c src/p521.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) $(LDLIBS_TEST) -o $@

$(BUILD)/test_api: tests/test_api.c $(BUILD)/libp521.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(BUILD)/libp521.a $(LDFLAGS) $(LDLIBS_TEST) -o $@

$(addprefix $(BUILD)/,$(SCHEME_TESTS)): $(BUILD)/%: tests/%.c src/p521.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) $(LDLIBS_TEST) -o $@

$(BUILD)/bench: bench/bench.c $(BUILD)/libp521.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(BUILD)/libp521.a $(LDFLAGS) -o $@

$(BUILD)/granular: bench/granular.c src/p521.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -o $@

check: $(BUILD)/test_field $(BUILD)/test_scalar $(BUILD)/test_wnaf $(BUILD)/test_api $(addprefix $(BUILD)/,$(SCHEME_TESTS))
	$(BUILD)/test_field
	$(BUILD)/test_scalar
	$(BUILD)/test_wnaf
	$(BUILD)/test_api
	@set -e; for test in $(SCHEME_TESTS); do $(BUILD)/$$test; done

# Exercise the 32-bit-compatible scalar path on hosts with 128-bit integers.
.PHONY: check-portable
check-portable:
	$(MAKE) BACKEND=29 BUILD=build/portable-29-g$(WINDOW_G)-p$(WINDOW_P) CPPFLAGS="$(CPPFLAGS) -U__SIZEOF_INT128__" check

# Optional tainted-secret branch/address check; requires Clang's MSan runtime.
# Intentional secret taint must be allowed across function return boundaries.
$(BUILD)/test_secret_flow: tests/test_secret_flow.c src/p521.c $(HEADERS) | $(BUILD)
	$(MSAN_CC) $(CPPFLAGS) $(CFLAGS) -O2 -fsanitize=memory -fno-sanitize-memory-param-retval -fno-omit-frame-pointer -fPIE -pie $< -o $@

check-secret-flow: $(BUILD)/test_secret_flow
	$(BUILD)/test_secret_flow

bench: $(BUILD)/bench
	$(BUILD)/bench

granular: $(BUILD)/granular
	$(BUILD)/granular --iterations 100

compare: $(BUILD)/bench
	python3 bench/compare.py --c-bin $(BUILD)/bench

clean:
	rm -rf build

# Fuzz both serial field backends without inheriting BACKEND's field flag.
FUZZ_CC ?= clang
FUZZ_BUILD ?= build/fuzz-g$(WINDOW_G)-p$(WINDOW_P)
FUZZ_CFLAGS ?= -O1 -g -std=c99 -Wall -Wextra -Wshadow -Wstrict-prototypes -fno-omit-frame-pointer -fno-pie -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all
FUZZ_CPPFLAGS := -Iinclude -Itests/fuzz $(shell pkg-config --cflags libcrypto) -DP521_WINDOW_G=$(WINDOW_G) -DP521_WINDOW_P=$(WINDOW_P)
FUZZ_LDFLAGS ?= -no-pie -fsanitize=fuzzer,address,undefined
FUZZ_HEADERS := $(wildcard tests/fuzz/*.h) $(HEADERS)
FUZZ_OBJECTS := $(addprefix $(FUZZ_BUILD)/,fuzz.o profiles.o openssl.o go.o backend58.o backend29.o)
FUZZ_REFERENCE ?= /tmp/libp521-reference

.PHONY: fuzz fuzz-corpus fuzz-smoke fuzz-go
fuzz: $(FUZZ_BUILD)/differential

$(FUZZ_BUILD):
	mkdir -p $@

$(FUZZ_BUILD)/%.o: tests/fuzz/%.c $(FUZZ_HEADERS) | $(FUZZ_BUILD)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) -pthread -c $< -o $@

$(FUZZ_BUILD)/backend58.o: tests/fuzz/backend.c src/p521.c $(FUZZ_HEADERS) | $(FUZZ_BUILD)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) -DFZ_PREFIX=fuzz58_ -c $< -o $@

$(FUZZ_BUILD)/backend29.o: tests/fuzz/backend.c src/p521.c $(FUZZ_HEADERS) | $(FUZZ_BUILD)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) -DFZ_PREFIX=fuzz29_ -DP521_FIELD_29 -c $< -o $@

$(FUZZ_BUILD)/differential: $(FUZZ_OBJECTS)
	$(FUZZ_CC) $(FUZZ_LDFLAGS) $^ $(LDLIBS_TEST) -pthread -o $@

fuzz-corpus:
	python3 tests/fuzz/corpus.py --output $(FUZZ_BUILD)/corpus

fuzz-smoke: fuzz fuzz-corpus
	$(FUZZ_BUILD)/differential $(FUZZ_BUILD)/corpus -runs=256 -seed=521 -max_len=4096 -timeout=20 -rss_limit_mb=2048 -artifact_prefix=$(FUZZ_BUILD)/

$(FUZZ_BUILD)/go-oracle: tests/fuzz/go_main.go tests/fuzz/build_go.py bench/compare.py | $(FUZZ_BUILD)
	python3 tests/fuzz/build_go.py --reference $(FUZZ_REFERENCE) --output $@

fuzz-go: $(FUZZ_BUILD)/go-oracle
