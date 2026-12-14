VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
IMAGE ?= ghcr.io/nergyr/vigie

.PHONY: build test lint run demo docker helm-lint clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o vigie ./cmd/vigie

test:
	go test -race ./...

lint:
	gofmt -l . | (! grep .) && go vet ./... && node --check web/static/app.js

run: build
	./vigie serve -config examples/vigie.yaml

demo: build
	./vigie demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

helm-lint:
	helm lint deploy/helm/vigie
	helm template t deploy/helm/vigie > /dev/null

clean:
	rm -f vigie *.db *.db-shm *.db-wal
