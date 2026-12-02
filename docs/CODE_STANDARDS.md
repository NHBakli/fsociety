# Code Standards and Best Practices — fsociety

> **Status: mandatory.** Anyone, human or agent, who modifies the code must
> read this document before starting and follow the completion checklist.
> If this document conflicts with a local habit, this document wins.
> Exceptions must be justified in the code and in review.

## 1. Standards and references

- Language: **C17** (`-std=c17`). C23 is accepted only when the project
  toolchain explicitly supports it.
- Security references: **SEI CERT C**, **MISRA C / NASA Power of 10**, and
  the **ANSSI** secure C programming guide.
- Windows code must remain buildable with MinGW-w64 and readable by a C
  developer. Win32 APIs are allowed, but must be encapsulated.

## 2. Engineering principles

- **KISS**: a simple, readable solution beats premature optimization. No
  nested ternaries or hard-to-follow pointer arithmetic.
- **DRY**: factor repeated code into `static` functions or module helpers.
  Do not copy-paste blocks of more than a few lines.
- **SRP**:
  - one `.c` file = one coherent module;
  - one function = one action, **50 lines maximum** (ideally 40);
  - a public function must not mix validation, I/O, allocation, and
    formatting.
- **Fail Fast**: validate parameters at the start of the function with guard
  clauses. Return an error status immediately.
- **Least privilege**:
  - no mutable global variable, except state required by a callback API with
    no context parameter (see §11);
  - use `static` for every function or variable internal to a `.c` file;
  - use `const` for all read-only data;
  - open processes and services with the minimum required rights.

## 3. Repository layout

```text
fsociety/
├── common/                  # Host-testable shared code
│   ├── include/
│   ├── src/
│   └── tests/
├── implant/
│   ├── include/             # Public implant API
│   ├── src/                 # Internal modules
│   │   └── modules/<name>/
│   ├── tests/
│   └── Makefile             # Deprecated, see scripts/build_payload.sh
├── server/
├── controller/
├── scripts/                 # Build, tests, checks
├── docs/                    # Technical documentation
├── build/                   # Build artefacts, ignored by Git
├── .clang-format
├── .clang-tidy
├── .editorconfig
└── Makefile
```

### File rules

- A `.h` file contains declarations only: prototypes, `typedef`, `struct`,
  `enum`, constants, and optional `static inline` helpers. No non-inline
  function definition, no allocation, no state.
- Every `.h` file has an include guard without a leading underscore:

```c
#ifndef MODULE_H
#define MODULE_H

/* ... */

#endif /* MODULE_H */
```

- A header must be self-contained: it includes what it needs to compile
  alone.
- Public symbols are prefixed with the module name (`fivenine_`, `config_`,
  `injection_`, `whiterose_`, `keylog_`, `fs_`).
- Internal functions are `static` and are not exposed in the `.h` file.

## 4. Naming

| Element | Convention | Example |
| --- | --- | --- |
| Local variables | `snake_case` | `byte_count` |
| Parameters | `snake_case` | `dll_path`, `info_out` |
| Functions | `module_action` | `fivenine_svc_install()` |
| Internal functions | `module_action` + `static` | `static int svc_open_key()` |
| Macros / constants | `UPPER_SNAKE_CASE` | `FIVENINE_NAME_MAX` |
| Structures (`typedef`) | `snake_case` + `_s` | `fivenine_ctx_s` |
| Enumerations (`typedef`) | `snake_case` + `_e` | `config_status_e` |
| Enum values | `UPPER_SNAKE_CASE` prefixed | `CONFIG_OK`, `CONFIG_ERR_IO` |
| Booleans | `is_`, `has_`, `can_` prefix | `is_admin`, `has_backup` |
| Output pointers | `_out` suffix | `dll_out`, `info_out` |

- Code identifiers and comments are written in **English**.
- No opaque abbreviations. `svc` is accepted for *service* in the `fivenine`
  module because it is already used throughout; new modules write `service`.
- User-facing documents may still be translated separately, but code and
  engineering documentation use English.

## 5. Layout

- Indentation: **4 spaces**, never tabs.
- Line length: **100 characters maximum**.
- Braces are mandatory for every block (`if`, `else`, `for`, `while`, `do`,
  `switch`), even for a single statement.
- Nesting depth: **3 levels maximum**. Use early returns or dedicated
  functions.
- One declaration per line.
- No blank line at the start or end of a function.
- `switch` case labels are indented inside the `switch`.
- No magic numbers: every literal other than `0`, `1`, `-1` must be a named
  constant (`enum` or `#define`).

## 6. Types and memory safety

- Use `<stdint.h>` (`uint8_t`, `uint32_t`, `int32_t`, etc.) when the exact
  size matters.
- Use `size_t` for object sizes, lengths, and array indexes.
- Use `<stdbool.h>` (`bool`, `true`, `false`) for predicates.
- Initialize every variable and pointer at declaration.
- Check every allocation (`malloc`, `calloc`, `realloc`).
- After `free`, set the pointer to `NULL`.
- Centralize cleanup with the `goto cleanup` pattern when a function opens
  multiple resources.
- Check `size_t` ↔ `DWORD`/`int` conversions: reject values that are too
  large instead of silently truncating them.
- No variable-length arrays (VLA). Use a named constant or a controlled
  allocation.
- No unbounded recursion. Recursion must have a provable stop condition and
  a maximum depth.
- No undefined behavior: no use-after-free, no out-of-bounds access, no
  invalid shift, no division by zero.

## 7. Strings

- **Forbidden functions**: `gets()`, `strcpy()`, `strcat()`, `sprintf()`,
  and `scanf()` without a width.
- **Required alternatives**: `fgets()`, `snprintf()`, `strncat()` with an
  explicit size check and final `'\0'`, or a module copy helper.
- Always check the `snprintf` return value when truncation is possible.
- Never trust input read from a file, the network, the registry, or the
  command line.

## 8. Preprocessor and macros

- Prefer `static inline`, `enum`, or `const` over macros.
- If a macro is unavoidable:
  - parenthesize every parameter;
  - parenthesize the whole expression;
  - avoid side effects in arguments.
- Build-time constants from the build system (`FS_C2_HOST`, `FS_C2_PORT`)
  remain macros, with a safe default value.

## 8bis. Comments and readability

### Principle

- A comment explains **why**, not **what**.
- The code must be readable without comments; a comment adds information
  that is not already obvious from the code.
- A stale or incorrect comment is more dangerous than no comment.

### When to comment

Comments are allowed and expected for:

- a non-obvious decision or a Win32 workaround;
- a security, privilege, or lifetime constraint;
- a resource whose ownership is not obvious (`HANDLE`, remote memory,
  socket);
- a reason not to do something ("we do not stop the service here because…");
- a known limitation, observable trace, or cleanup procedure;
- a deliberate deviation from these standards;
- a `TODO` or `FIXME` linked to a ticket.

Examples of useful comments:

- the service configuration is restored **before** stopping the service,
  otherwise the payload thread is killed before sending `RESULT`;
- `SVC_PERSIST_MIN` performs one write and keeps the original state in
  session memory;
- the keylog state is `static` because the Win32 callback has no context;
- `runas` is used only when the current token is filtered.

### When not to comment

- Obvious code: `i++ /* increment i */`.
- Paraphrasing a function or type name.
- Commented-out code: delete it, Git keeps the history.
- Change history, author, date, or version number.
- Decorative banners such as `/* ==================== */`.
- Long end-of-line comments that hide the code.
- Multi-paragraph explanations inside a `.c` file: move them to `docs/` or
  to the Doxygen block in the `.h` file.

### Format

- Language: **English only**, everywhere in code and engineering
  documentation.
- Use `/* ... */` for block comments.
- `//` is allowed only for a short single-line comment placed **above** the
  code, never at the end of a line.
- Target length: **1 to 3 lines**; **5 lines maximum** for a non-obvious
  security justification. Doxygen API blocks are exempt from this limit but
  must stay concise.
- Respect the general **100-character** line limit.
- No empty comments and no decorative separators.
- A `TODO` must be actionable:

```c
/* TODO(#4): test this path with Defender enabled. */
```

### Doxygen

- Mandatory for every public API, as described in §9.
- `@brief` is one short sentence that does not paraphrase the name.
- Document the contract: preconditions, errors, side effects, and resource
  ownership.
- Do not document every obvious parameter: Doxygen must help, not fill
  space.
- Update Doxygen whenever the public API changes.

### Security and persistence comments

For persistence, elevation, injection, or registry code, document when
relevant:

- the required privilege;
- the artefact created or modified;
- the observable trace;
- the restoration or cleanup procedure;
- the known limitation ("not tested on a VM", "detection possible", etc.).

## 9. Documentation (Doxygen)

Every function exposed in a `.h` file must be documented:

```c
/**
 * @brief Initialize the configuration structure.
 *
 * @param[out] cfg Pointer to the structure to initialize (non-NULL).
 * @param[in]  id  Unique module identifier.
 * @return STATUS_OK on success, STATUS_ERR_PARAM if cfg is NULL.
 */
status_e config_init(config_s *cfg, uint32_t id);
```

- Use `@param[in]`, `@param[out]`, or `@param[in,out]` as appropriate.
- Use `@return` for every non-`void` function.
- Document preconditions, possible errors, and side effects.
- Update the documentation whenever a public API changes.

## 10. Error handling

- A module exposes an explicit status enumeration:

```c
typedef enum fivenine_status_e {
    FIVENINE_OK = 0,
    FIVENINE_ERR_PARAM = -1,
    FIVENINE_ERR_IO = -2
} fivenine_status_e;
```

- `0` means success; negative values are errors.
- Never ignore the return value of a function that can fail.
- Functions that produce a user message take a buffer and its size, and
  guarantee a final `'\0'`.
- Keep Win32 error codes (`GetLastError()`) in the message or log when they
  help diagnosis.

## 11. Documented exceptions

Some C/Win32 APIs have no context parameter. Only in that case is a single,
documented `static` state allowed:

- low-level keyboard hook callback (`keylog`);
- data required before application code runs while loading the DLL;
- Win32 service state when the API cannot carry a context.

Rules for these exceptions:

- one `static` object per module;
- name prefixed with `s_`;
- non-concurrent access or protected access;
- a comment explaining why the context cannot be passed;
- no other mutable global variable.

## 12. Compilation, analysis, and tests

### Mandatory flags (GCC / Clang)

```makefile
CFLAGS = -std=c17 -Wall -Wextra -Werror -pedantic \
         -Wshadow -Wconversion -Wsign-conversion \
         -Wformat=2 -Wundef -Wstrict-prototypes
```

Recommended additional flags for Windows code:

```makefile
CFLAGS += -Wvla -Wcast-qual -Wpointer-arith -Wwrite-strings
CFLAGS += -D_WIN32_WINNT=0x0601
```

### Sanitizers (host code)

```makefile
LDFLAGS_DEBUG = -fsanitize=address,undefined -fno-omit-frame-pointer
```

Sanitizers do not replace the MinGW build: both checks are complementary.

### Repository tooling

- `.clang-format`: automatic formatting.
- `.clang-tidy`: static analysis.
- `.editorconfig`: indentation and line endings.
- `scripts/check_code_style.sh`: checks formatting, forbidden functions,
  line length, runs `cppcheck` / `-fanalyzer` when available, and builds the
  payload with the strict flags.
- `make check`: single local entry point.

### Checklist before commit / Pull Request

- [ ] Builds without warnings using the mandatory flags.
- [ ] Code is formatted with `clang-format`, or follows the style manually
      when the tool is unavailable.
- [ ] Static analysis passed (`clang-tidy` / `cppcheck` / `-fanalyzer`) or
      the gap is justified.
- [ ] Unit tests run; sanitizers used for host code.
- [ ] `scripts/check_code_style.sh` passes.
- [ ] Doxygen is up to date for every public API change.
- [ ] User documentation and test protocols are updated.
- [ ] Comments explain *why*, not *what*.
- [ ] No commented-out code.
- [ ] No stale comments.
- [ ] Every `TODO` references a ticket.
- [ ] No secret, real IP address, or build artefact committed.
- [ ] The diff contains no out-of-scope change.

## 13. fsociety-specific rules

- Offensive code remains **educational and restricted to the isolated lab**.
  No test outside an authorized VM, no real target.
- The C2 address must never be hard-coded in the sources: it is embedded at
  build time from `.env`.
- Obfuscated operator commands must not appear in clear text in the binary.
- Persistence mechanisms must remain reversible and documented: backup,
  restoration, known limitations.
- Every persistence feature must state:
  - the required privilege;
  - the artefacts created;
  - the observable traces;
  - the cleanup procedure;
  - the tests performed and those still pending.
- Never present a feature that was not tested in a VM as validated.

## 14. Agent workflow

1. Read this document and `docs/CONTEXT.md`.
2. Identify the files in scope; do not modify neighboring modules without
   need.
3. Write or adapt tests before refactoring when possible.
4. Modify the code in small, buildable steps.
5. Run `make check` (or `scripts/check_code_style.sh`).
6. Update the documentation and relevant test protocols.
7. Summarize changes, checks, and remaining limitations.

When in doubt, choose the simplest, most readable, and most testable
solution.
