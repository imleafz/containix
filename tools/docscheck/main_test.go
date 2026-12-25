package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckADRIndexChecksFourDigitRecords(t *testing.T) {
	dir := t.TempDir()
	files := []string{
		filepath.Join(dir, "0001-a.md"),
		filepath.Join(dir, "0010-b.md"),
		filepath.Join(dir, "README.md"),
		filepath.Join(dir, "template.md"),
	}
	for _, file := range files {
		if err := os.WriteFile(file, []byte("# test\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	index := filepath.Join(dir, "README.md")
	if err := os.WriteFile(index, []byte("- [0001](0001-a.md)\n- [0010](0010-b.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var problems []string
	checkADRIndex(index, files, dir, &problems)
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}

	if err := os.WriteFile(index, []byte("- [0001](0001-a.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	problems = nil
	checkADRIndex(index, files, dir, &problems)
	if len(problems) != 1 || !strings.Contains(problems[0], "0010-b.md") {
		t.Fatalf("expected missing 0010-b.md problem, got %v", problems)
	}
}
