IMAGE ?= sen-auth:go

.PHONY: build image test run
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sen .

image:
	docker build -t $(IMAGE) .

test:
	go test ./...

run: build
	./sen --config config.json
