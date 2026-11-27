GO_IMAGE ?= golang:1.27
USE_DOCKER ?= 1

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

PKG := github.com/heliophane/winupdate2hook
LDFLAGS := -s -w -X $(PKG)/internal/version.Version=$(VERSION) -X $(PKG)/internal/version.Commit=$(COMMIT) -X $(PKG)/internal/version.Date=$(BUILD_DATE)

ifeq ($(USE_DOCKER),1)
define RUN_GO
docker run --rm \
	-v "$(CURDIR):/src" \
	-v winupdate2hook-gomod:/go/pkg/mod \
	-v winupdate2hook-gocache:/root/.cache/go-build \
	-w /src \
	-e CGO_ENABLED=$(1) \
	$(if $(2),-e GOOS=$(2)) \
	$(if $(3),-e GOARCH=$(3)) \
	$(GO_IMAGE) go $(4)
endef
else
define RUN_GO
CGO_ENABLED=$(1) $(if $(2),GOOS=$(2)) $(if $(3),GOARCH=$(3)) go $(4)
endef
endif

.PHONY: vet test build-windows check clean

vet:
	$(call RUN_GO,1,,,vet ./...)
	$(call RUN_GO,0,windows,amd64,vet ./...)
	$(call RUN_GO,0,windows,arm64,vet ./...)

test:
	$(call RUN_GO,1,,,test -race -count=1 -v ./...)

build-windows:
	mkdir -p dist
	$(call RUN_GO,0,windows,amd64,build -trimpath -ldflags="$(LDFLAGS)" -o dist/winupdate2hook-windows-amd64.exe ./cmd/winupdate2hook)
	$(call RUN_GO,0,windows,arm64,build -trimpath -ldflags="$(LDFLAGS)" -o dist/winupdate2hook-windows-arm64.exe ./cmd/winupdate2hook)

check: vet test build-windows

clean:
	rm -rf dist
