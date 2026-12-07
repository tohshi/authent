package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditActionValidationIsCurrent(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	want, err := generate(filepath.Join(root, source))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, output))
	if err != nil {
		t.Fatal(err)
	}
	// Git may check out the generated file with CRLF line endings.
	got = bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Fatal("admin audit action validation is out of date; run go generate from the repository root")
	}
}
