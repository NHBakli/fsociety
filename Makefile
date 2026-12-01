.PHONY: all clean payload

all:
	$(MAKE) -C server
	$(MAKE) -C controller
	$(MAKE) -C implant

# Payload Windows : lit .env (C2_HOST/C2_PORT) et embarque l'adresse au build.
payload:
	./scripts/build_payload.sh

clean:
	$(MAKE) -C server clean
	$(MAKE) -C controller clean
	$(MAKE) -C implant clean
