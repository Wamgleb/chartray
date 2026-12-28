VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null)
DATE     ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  := -s -w \
	-X github.com/Wamgleb/chartray/internal/cli.version=$(VERSION) \
	-X github.com/Wamgleb/chartray/internal/cli.commit=$(COMMIT) \
	-X github.com/Wamgleb/chartray/internal/cli.date=$(DATE)

.PHONY: build test lint parity clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/chartray ./cmd/chartray

test:
	go test -race -count=1 ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)
	go vet ./...

bin/helm:
	go build -o bin/helm helm.sh/helm/v4/cmd/helm

parity: build bin/helm
	hack/parity.sh bin/helm bin/chartray hack/parity-local.txt out/local
	hack/parity.sh bin/helm bin/chartray hack/parity-charts.txt out/public

clean:
	rm -rf bin out
