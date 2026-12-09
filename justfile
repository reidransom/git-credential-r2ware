# git-credential-r2ware justfile

default:
    @just --justfile "{{justfile()}}" --list

# Run Go unit tests and static analysis
test:
    go test -race ./...
    go vet ./...

# Cross-compile macOS binaries into dist/
build:
    mkdir -p dist
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/git-credential-r2ware-darwin-arm64 .
    CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/git-credential-r2ware-darwin-amd64 .
