.PHONY: build test test-race clean run

BINARY_NAME=bin/sentinel

build:
	go build -o $(BINARY_NAME) ./cmd/sentinel

test:
	go test -v ./...

test-race:
	go test -v -race ./...

run: build
	./$(BINARY_NAME)

clean:
	go clean
	rm -rf bin
