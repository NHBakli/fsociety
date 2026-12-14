.PHONY: all clean payload check test format

all:
	$(MAKE) -C server
	$(MAKE) -C controller
	$(MAKE) -C implant

# Windows payload: read .env (C2_HOST/C2_PORT) and embed the address at build time.
payload:
	./scripts/build_payload.sh

# Check coding standards and build the payload with strict flags.
check:
	./scripts/check_code_style.sh

# Fast host-side test gate (no VM). Green before any lab VM run.
test:
	./scripts/run_tests.sh

# Format C sources with clang-format when available.
format:
	@if command -v clang-format >/dev/null 2>&1; then \
		find common implant -type f \( -name '*.c' -o -name '*.h' \) \
			-print0 | xargs -0 clang-format -i; \
	else \
		echo "clang-format absent"; \
	fi

clean:
	$(MAKE) -C server clean
	$(MAKE) -C controller clean
	$(MAKE) -C implant clean
