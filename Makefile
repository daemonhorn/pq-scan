# Builds both tools into ./bin. Needs Go 1.27.4+ (go.mod pins it; an older
# system Go downloads the pinned toolchain automatically).
.PHONY: all test vet clean
all:
	go build -o bin/tlsscan ./cmd/tlsscan
	go build -o bin/sshscan ./cmd/sshscan
test:
	go test ./...
vet:
	go vet ./...
clean:
	rm -rf bin
