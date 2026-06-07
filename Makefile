BINARY=kubecure
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

.PHONY: build test clean install lint run

build:
	go build -ldflags="-X 'main.version=$(VERSION)'" -o $(BINARY) .

test:
	go test ./... -v -count=1

clean:
	rm -f $(BINARY)
	go clean

install:
	go install -ldflags="-X 'main.version=$(VERSION)'" .

lint:
	golangci-lint run ./...

run: build
	./$(BINARY) scan -d ./testdata

deps:
	go mod tidy
