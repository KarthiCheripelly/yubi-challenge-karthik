IMAGE := voiceguard:1.0.0

.PHONY: run test local bench clean

## One command: build image (runs tests inside), then run the end-to-end demo
run:
	docker build -t $(IMAGE) .
	docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)

test:
	PYTHONPATH=src python -m pytest -q

## Same as `run` but without Docker
local:
	PYTHONPATH=src python -m voiceguard demo --calls 100000 --out out

bench:
	PYTHONPATH=src python -m voiceguard demo --calls 100000 --out out

clean:
	rm -rf out
