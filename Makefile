BINARY  := ports
PKG     := ./cmd/ports
LDFLAGS := -s -w

.PHONY: build test vet fmt run portal clean dist

build:
	go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) $(PKG)

test:
	go test ./... -count=1

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

run: build
	./$(BINARY) -target 127.0.0.1 -ports 22,80,443 -Pn

portal: build
	./$(BINARY) -web 127.0.0.1:8080

# Cross-compiled release binaries into dist/. SYN scanning is Unix-only;
# the Windows build explains that instead of failing to compile.
dist:
	mkdir -p dist
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ports-linux-amd64 $(PKG)
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ports-macos-arm64 $(PKG)
	GOOS=darwin  GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ports-macos-amd64 $(PKG)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ports-windows-amd64.exe $(PKG)

clean:
	rm -f $(BINARY)
	rm -rf dist
