# Build, test and cross-compile helpers. `go vet` runs with -unsafeptr=false:
# the Npcap binding turns Win32 call results into pointers, which go vet's
# unsafeptr check no longer accepts for any syscall.
#
# TAGS includes with_utls: sing-box's REALITY/uTLS client is compiled only with
# that build tag, and `lanbridge run -vless ...` needs it.

GOOS   ?= $(shell go env GOOS)
GOARCH ?= $(shell go env GOARCH)
EXT    :=$(if $(filter windows,$(GOOS)),.exe,)
TAGS   ?= with_utls

.PHONY: build test vet cross tidy clean

build:
	go build -tags "$(TAGS)" -o bin/lanbridge$(EXT) ./cmd/lanbridge

test:
	go test -tags "$(TAGS)" -count=1 ./...

vet:
	go vet -tags "$(TAGS)" -unsafeptr=false ./...

cross:
	GOOS=windows GOARCH=amd64 go build -tags "$(TAGS)" -o bin/lanbridge-windows-amd64.exe ./cmd/lanbridge
	GOOS=linux   GOARCH=amd64 go build -tags "$(TAGS)" -o bin/lanbridge-linux-amd64 ./cmd/lanbridge
	GOOS=darwin  GOARCH=arm64 go build -tags "$(TAGS)" -o bin/lanbridge-darwin-arm64 ./cmd/lanbridge
	GOOS=darwin  GOARCH=amd64 go build -tags "$(TAGS)" -o bin/lanbridge-darwin-amd64 ./cmd/lanbridge

tidy:
	go mod tidy

clean:
	rm -rf bin
