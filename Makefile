# Go toolchain lives in docker only (standing rule): every go command runs
# through this make harness with named cache volumes.
IMAGE ?= golang:1.26
RUN := docker run --rm -e CGO_ENABLED=0 \
	-v $(PWD):/src -w /src \
	-v dmspb-go-gomod:/go/pkg/mod -v dmspb-go-gocache:/root/.cache/go-build \
	$(IMAGE)

.PHONY: fmt vet test build
fmt:
	$(RUN) gofmt -w /src

vet: fmt
	$(RUN) go vet ./...

test: vet
	$(RUN) sh -c 'go vet ./... && go test ./...' && echo SUITE-RAN

build: vet
	$(RUN) env GOOS=linux GOARCH=amd64 go build -trimpath \
		-ldflags '-s -w' -o /src/dist/dms-password-bridge ./src
