# Agent Instructions — fsociety

This file applies to every agent or developer modifying the repository.

## Read before changing anything

1. [`docs/CODE_STANDARDS.md`](docs/CODE_STANDARDS.md) — mandatory standards.
2. [`docs/CONTEXT.md`](docs/CONTEXT.md) — architecture and current project
   state.
3. [`lab/manifest.md`](lab/manifest.md) — lab scope.

## Non-negotiable rules

- Language: **C17**, with the strict flags defined in
  `docs/CODE_STANDARDS.md`.
- One function does one thing and stays **≤ 50 lines**.
- No mutable global variable, except the documented exception in §11 of the
  standards.
- No `strcpy`, `strcat`, `sprintf`, `gets`, or `scanf` without a width.
- Every allocation and Win32 handle is checked and released.
- Every public API is documented with Doxygen in its `.h` file.
- The C2 address must never be hard-coded: it comes from `.env` at build
  time.
- No secret, real IP address, or build artefact is committed.
- Tests outside the lab are forbidden. The project is educational and
  restricted to an isolated, authorized VM.

## Comments

- Write comments in **English only**.
- Explain **why**, not **what**.
- Target 1–3 lines; 5 lines maximum for a non-obvious security
  justification.
- No decorative banners.
- No commented-out code.
- Every `TODO` references a ticket, for example
  `/* TODO(#4): test this path with Defender enabled. */`.
- Comment quality is reviewed manually. `make check` only enforces line
  length, formatting, and compilation.

## Before declaring a task complete

```sh
make check
```

Then verify:

- [ ] MinGW build without warnings;
- [ ] `scripts/check_code_style.sh` passes;
- [ ] relevant tests run;
- [ ] documentation and protocols updated;
- [ ] comments are useful, short, and in English;
- [ ] limitations and tests not performed are explicitly stated.

If a tool (`clang-format`, `clang-tidy`, `cppcheck`) is not installed, say so
and apply the rules manually.
