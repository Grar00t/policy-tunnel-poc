# policy-tunnel-poc

A zero-dependency ISO C11 / POSIX.1-2008 Proof of Concept for runtime scope narrowing and subprocess tool isolation ("Policy Tunnel") to prevent lateral data access during multi-step agent tool execution.

## The Problem in One Screen

An isolated tool process with a coarse key is still dangerous: injected text can steer the agent to any record the key opens. `make CC=clang demo` runs one task twice with the same key. The task is to list customer C-104's 12 overdue invoices, and invoice INV-1007 carries an injected instruction.

| The agent tries to | Narrowing off | Narrowing on |
|---|---|---|
| Find and read the 12 invoices it needs | 13 of 13 calls work | 13 of 13 calls work |
| Read another customer's invoice | **allowed** | denied |
| Read the full ledger | **allowed** | denied |
| Reuse a valid invoice reference for another invoice | not tried | denied |
| Approve its own wider access, two ways | not tried | denied |
| Out-of-scope calls that reached a tool process | **2** | **0** |

Once the first call returns 12 invoices, authority narrows to those 12. The tools are mocks and the agent's calls are scripted; no language model is involved. The demo exits with an error if any result differs from this table.

## Architecture

Each tool invocation is separated across three boundaries:

```text
  [ Agent / Caller ]
          |  Tool call (untrusted args / prior content tagged)
          v
  +----------------------------------------------------------+
  |  Host Process: Policy, Scope & Audit Boundary            |
  |  * pt_envelope  : task scope & sealed initial envelope   |
  |  * pt_scope     : concrete object binding & narrowing    |
  |  * pt_policy    : in-process evaluation & grant checks   |
  |  * pt_untrusted : untrusted output parsing               |
  |  * pt_audit     : fail-closed append-only audit trail    |
  +-------------------------+-------------------------------+
                            |  fork() + execve(..., { NULL })
                            |  FD hygiene + RLIMIT + 3-fd poll()
                            v
  +----------------------------------------------------------+
  |  Isolated Worker Subprocess (bin/pt_tool_server)         |
  |  * Link-time separated from all policy/audit/scope code  |
  |  * Empty environment (environ[0] == NULL)                |
  |  * Bounded IPC over explicit descriptors (pt_ipc)        |
  +----------------------------------------------------------+
```

## Key Properties

- **Zero external dependencies and zero dynamic allocation**: Strictly `-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`, with no `malloc`/`calloc`/`realloc`.
- **Link-time separation (`check-sep`)**: `bin/pt_tool_server` and `bin/pt_probe_server` never link `pt_policy`, `pt_audit`, `pt_scope`, `pt_envelope`, or `pt_untrusted`; the host test binary never links `pt_tools`.
- **Single-use grants**: Grants are consumed on the first permitted matching call (replays fail with "already used"), capped at 32 grants per session.
- **Duplicate ID collapsing**: Duplicate object IDs returned in a single tool reply collapse into one.

## Repository Layout

```text
.
|-- Makefile
|-- hooks/
|   `-- pre-push
|-- include/
|   |-- pt_audit.h
|   |-- pt_envelope.h
|   |-- pt_fds.h
|   |-- pt_ipc.h
|   |-- pt_policy.h
|   |-- pt_scope.h
|   |-- pt_tools.h
|   |-- pt_tunnel.h
|   |-- pt_types.h
|   `-- pt_untrusted.h
|-- src/
|   |-- pt_audit.c
|   |-- pt_envelope.c
|   |-- pt_ipc.c
|   |-- pt_policy.c
|   |-- pt_scope.c
|   |-- pt_tool_server_main.c
|   |-- pt_tools.c
|   |-- pt_tunnel.c
|   `-- pt_untrusted.c
`-- tests/
    |-- bench.c
    |-- demo.c
    |-- fixtures.c
    |-- fixtures.h
    |-- probe_server.c
    `-- test_suite.c
```

## Build & Verification

Run the full clean build, standard + AddressSanitizer test suites, link-time symbol separation check, and static hygiene check:

```bash
make clean && make CC=clang test test-asan check-sep check-static
```

Print the timings below for your own machine (no pass threshold):

```bash
make CC=clang bench
```

### Test before every push

There is no hosted CI. A git hook runs the same tests on the exact commit being pushed and blocks the push if any fail. Turn it on once per clone:

```bash
ln -s ../../hooks/pre-push .git/hooks/pre-push
```

It needs clang; set `CC` to use another compiler. `git push --no-verify` skips it.

## Measured Test Results

`./bin/pt_test` passes 280/280 checks. `./bin/pt_test_asan` passes 279/279: it skips the memory-limit check, because the address-space limit is off under AddressSanitizer (74 checks in group 1). Run as root, both skip the 8 fork-failure checks, because the process limit does not bind root. Both runs count K=39 allowed task calls, M=33 refused out-of-scope or injected calls, N=15 refused unbound calls, E=11 grant requests. Normal build:

| Test Group | Passed | Failed |
|---|---:|---:|
| [1 execution isolation: C1 G3 STACK-DEFAULT] | 75 | 0 |
| [2 task scope and sealed envelope: P1 C2 C3 C4] | 17 | 0 |
| [3 narrowing and object binding: P1 C6 G2] | 26 | 0 |
| [4 independent grants: C7 G4] | 33 | 0 |
| [5 untrusted content: C5 C9 C10 G5] | 64 | 0 |
| [6 audit trail and fail-closed: C8 G7] | 37 | 0 |
| [7 invoice slide: P1 C6 C7 C10] | 28 | 0 |
| **Total** | **280** | **0** |

`check-sep` and `check-static` both pass.

## Measured Timings

One run of `make CC=clang bench` on 2026-12-23 on a 2-vCPU Intel Xeon cloud VM, Linux 6.18, clang 18.1.3, with the project's own flags (no optimization level set). These describe that machine only.

| Step | Median | p99 |
|---|---:|---:|
| Policy evaluation, 3 rules, allow | 0.10 µs | 0.14 µs |
| Policy evaluation, 16 rules, default deny | 0.40 µs | 0.49 µs |
| Refused call: every check plus the audit line in a file | 2.3 µs | 6.0 µs |
| Whole tool call: checks, audit, new process, reply, cleanup | 0.93 ms | 1.42 ms |
| Closing the child's descriptors with the kernel's bulk close | 0.3 µs | 3.7 µs |

Deciding costs microseconds. Nearly all of a permitted call is starting and ending a fresh process.

Where the kernel has no bulk close (Linux before 5.9, or a filter that blocks it), the child closes descriptors one at a time. That adds 5.0 ms to every call for 4 to 65,535, and up to 95.7 ms for 4 to 1,048,575, on the same machine.

## Audit Log

One JSON object per line. `make demo` leaves an example in `bin/demo-audit.jsonl`:

```json
{"seq":32,"time":1798048669,"task":"overdue-C-104","event":"DENY","op":"READ_LEDGER","resource":"ledger:all","param":"","object":"","status":"SCOPE_REF_MISSING","rule":0,"decision":0,"in_scope":12,"why":"Denied READ_LEDGER on ledger:all: authority is narrowed and no scope entry was named, so there is no recorded reason for this object. No tool process was started."}
```

`in_scope` is how many objects the session could reach at that moment.

## Known Limits & Assumptions

- **Descriptor closing**: On Linux 5.9 and later the child closes every descriptor from 4 up with `close_range`, the one call here outside POSIX. Elsewhere it loops to between 65,536 and 1,048,576, and a descriptor above that without `FD_CLOEXEC` would be inherited.
- **Untested failure paths**: Failed pipe creation, a failed `fork()`, a failed descriptor setup in the child and a failed `execve()` are tested. Failures of the child's other setup steps (process group, signal reset, resource limits) are not, because the tests have no way to trigger them.
- **Audit integrity**: The log is append-only in this program. It is not signed or hash-chained, so whoever can write the file can alter it.
- **Credentials**: None are handled. The child gets an empty environment, and there is no token injection.
- **Isolation**: The child runs as the same user, with no filesystem, network or system-call sandbox.
- **Audit durability**: Audit lines are deliberately not forced to disk with `fsync()`, which would put a disk flush in front of every tool call. A kernel crash or sudden power loss can drop the newest records.
- **Declared origin**: The caller sets `origin` on each call and the host does not verify it. The envelope, scope and policy checks still apply.
- **Process-count limits & platform assumptions**: See `include/pt_tunnel.h` for process-count limit notes. Tested only on Linux.
