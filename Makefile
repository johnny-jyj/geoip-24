.PHONY: test extract

test:
	go test ./...

extract:
	go run ./cmd/extract
