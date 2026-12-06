.PHONY: build test tidy

build:
	go build -o bin/offloader ./cmd/offloader
	go build -o bin/offloader-server ./cmd/offloader-server
	go build -o bin/offloader-sidecar ./cmd/offloader-sidecar

test:
	go test -v ./...

tidy:
	go mod tidy
