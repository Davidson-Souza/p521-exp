CC ?= cc
AR ?= ar
BACKEND ?= 58
WINDOW_G ?= 6
WINDOW_P ?= 5
BUILD ?= build/$(BACKEND)-g$(WINDOW_G)-p$(WINDOW_P)
CFLAGS ?= -O3 -g -std=c99 -Wall -Wextra -Wshadow -Wstrict-prototypes
override CPPFLAGS += -Iinclude -Isrc -DP521_WINDOW_G=$(WINDOW_G) -DP521_WINDOW_P=$(WINDOW_P)
LDLIBS_TEST = $(shell pkg-config --libs libcrypto)
ifeq ($(BACKEND),29)
override CPPFLAGS += -DP521_FIELD_29
else ifeq ($(BACKEND),avx2)
override CPPFLAGS += -DP521_FIELD_29 -DP521_USE_AVX2
override CFLAGS += -mavx2
else ifneq ($(BACKEND),58)
$(error BACKEND must be 58, 29, or avx2)
endif
HEADERS := $(wildcard src/*.h) include/p521.h

.PHONY: all check bench granular compare clean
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

$(BUILD)/bench: bench/bench.c $(BUILD)/libp521.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(BUILD)/libp521.a $(LDFLAGS) -o $@

$(BUILD)/granular: bench/granular.c src/p521.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -o $@

check: $(BUILD)/test_field $(BUILD)/test_scalar $(BUILD)/test_wnaf $(BUILD)/test_api
	$(BUILD)/test_field
	$(BUILD)/test_scalar
	$(BUILD)/test_wnaf
	$(BUILD)/test_api

bench: $(BUILD)/bench
	$(BUILD)/bench

granular: $(BUILD)/granular
	$(BUILD)/granular --iterations 100

compare: $(BUILD)/bench
	python3 bench/compare.py --c-bin $(BUILD)/bench

clean:
	rm -rf build
