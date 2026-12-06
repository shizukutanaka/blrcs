package compliance

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var quotedImportRE = regexp.MustCompile(`"([^"]+)"`)

// TestREADMEImportPathsUseModulePath keeps README Go snippets copy-pasteable:
// repository imports must use the full module path rather than the unresolvable
// module-relative "blrcs/..." form. Standard library imports remain allowed.
func TestREADMEImportPathsUseModulePath(t *testing.T) {
	const modulePath = "github.com/shizukutanaka/blrcs"

	data, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}

	inGoBlock := false
	inImportList := false
	for lineNo, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if !inGoBlock {
				inGoBlock = trimmed == "```go"
			} else if trimmed == "```" {
				inGoBlock = false
				inImportList = false
			}
			continue
		}
		if !inGoBlock {
			continue
		}

		if strings.HasPrefix(trimmed, "import (") {
			inImportList = true
			continue
		}
		if inImportList && trimmed == ")" {
			inImportList = false
			continue
		}

		var matches [][]string
		if inImportList {
			matches = quotedImportRE.FindAllStringSubmatch(trimmed, -1)
		} else if strings.HasPrefix(trimmed, "import ") {
			matches = quotedImportRE.FindAllStringSubmatch(trimmed, 1)
		}
		for _, match := range matches {
			path := match[1]
			if path == modulePath || strings.HasPrefix(path, modulePath+"/") {
				continue
			}
			first, _, _ := strings.Cut(path, "/")
			if !strings.Contains(first, ".") && first != "blrcs" {
				continue // standard library
			}
			t.Errorf("README.md:%d: import %q does not use module path %q", lineNo+1, path, modulePath)
		}
	}
}
