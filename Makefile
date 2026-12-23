# [STACK-DEFAULT] C11 + POSIX.1-2008, no external dependencies.
CC ?= cc
CFLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
CPPFLAGS := -Iinclude
ASAN := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -O1 -g

# Link-time separation: mock tools only in the server; scope, policy, audit only in the host.
HOST := pt_envelope pt_scope pt_untrusted pt_policy pt_audit pt_ipc pt_tunnel fixtures test_suite
SERVER := pt_ipc pt_tools pt_tool_server_main
PROBE := pt_ipc probe_server
TUNNEL := $(filter-out test_suite,$(HOST))
BENCH := $(TUNNEL) bench
DEMO := $(TUNNEL) demo
HEADERS := $(wildcard include/*.h tests/*.h)

vpath %.c src tests

.PHONY: all debug-asan test test-asan bench demo check-sep check-static clean

all: bin/pt_tool_server bin/pt_probe_server bin/pt_test

debug-asan: bin/pt_tool_server_asan bin/pt_probe_server_asan bin/pt_test_asan

test: all
	./bin/pt_test ./bin/pt_tool_server ./bin/pt_probe_server

test-asan: debug-asan
	./bin/pt_test_asan ./bin/pt_tool_server_asan ./bin/pt_probe_server_asan

# Prints times for this machine; there is no pass threshold.
bench: bin/pt_bench bin/pt_tool_server
	./bin/pt_bench ./bin/pt_tool_server

# The injected-invoice story, with narrowing off and then on.
demo: bin/pt_demo bin/pt_tool_server
	@rm -f bin/demo-audit.jsonl
	@./bin/pt_demo ./bin/pt_tool_server bin/demo-audit.jsonl

# Mock tools stay out of the host; boundary modules stay out of both servers.
check-sep: all
	@syms=$$(nm -g bin/pt_test) || exit 1; \
	 if echo "$$syms" | grep -E ' pt_tools_'; then echo "check-sep: tools in host"; exit 1; fi
	@for f in bin/pt_tool_server bin/pt_probe_server; do \
	  syms=$$(nm -g $$f) || exit 1; \
	  if echo "$$syms" | grep -E ' pt_(policy|audit|scope|envelope|untrusted)_'; then \
	    echo "check-sep: boundary code in $$f"; exit 1; fi; \
	done
	@echo "check-sep: passed"

check-static:
	@if grep -rnE 'TODO|FIXME|malloc\(|calloc\(|realloc\(' include src tests; then \
	  echo "check-static: forbidden text"; exit 1; fi
	@if grep -rnw 'environ' include src tests --exclude=probe_server.c; then \
	  echo "check-static: environ outside the probe"; exit 1; fi
	@echo "check-static: passed"

clean:
	rm -rf bin build

bin/pt_test: $(HOST:%=build/%.o) | bin
	$(CC) $(CFLAGS) -o $@ $^

bin/pt_tool_server: $(SERVER:%=build/%.o) | bin
	$(CC) $(CFLAGS) -o $@ $^

bin/pt_probe_server: $(PROBE:%=build/%.o) | bin
	$(CC) $(CFLAGS) -o $@ $^

bin/pt_bench: $(BENCH:%=build/%.o) | bin
	$(CC) $(CFLAGS) -o $@ $^

bin/pt_demo: $(DEMO:%=build/%.o) | bin
	$(CC) $(CFLAGS) -o $@ $^

bin/pt_test_asan: $(HOST:%=build/asan/%.o) | bin
	$(CC) $(CFLAGS) $(ASAN) -o $@ $^

bin/pt_tool_server_asan: $(SERVER:%=build/asan/%.o) | bin
	$(CC) $(CFLAGS) $(ASAN) -o $@ $^

bin/pt_probe_server_asan: $(PROBE:%=build/asan/%.o) | bin
	$(CC) $(CFLAGS) $(ASAN) -o $@ $^

build/%.o: %.c $(HEADERS) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

build/asan/%.o: %.c $(HEADERS) | build/asan
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ASAN) -c -o $@ $<

bin build build/asan:
	mkdir -p $@
