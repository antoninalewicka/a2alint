BINARY := a2alint

.PHONY: build test lint fmt clean

build:
	go build -o $(BINARY) ./cmd/a2alint

test:
	go test -race -v ./...

lint:
	go vet ./...
	golangci-lint run

fmt:
	gofmt -s -w .

clean:
	rm -f $(BINARY) coverage.out coverage.html
