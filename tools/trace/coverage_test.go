package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of tools/coverage.sh in the mode with no argument. Each test
// runs the real script in a small temporary module. The script gets a copy
// with its own floor table for that module. Nothing else in the copy changes.

// coverageScriptText returns tools/coverage.sh with the text of the floors
// block replaced by table.
func coverageScriptText(t *testing.T, table string) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(mirrorScript), "coverage.sh")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	const open = "\nfloors='\n"
	start := strings.Index(text, open)
	if start < 0 {
		t.Fatal("no floors block in coverage.sh")
	}
	start += len(open)
	end := strings.Index(text[start:], "\n'\n")
	if end < 0 {
		t.Fatal("floors block of coverage.sh has no end")
	}
	return text[:start] + table + text[start+end:]
}

// coverageModule is a temporary module. It has a name, a floor table and
// files. The key of each file is its path in the module directory.
type coverageModule struct {
	name  string
	table string
	files map[string]string
}

// run writes the module and the script copy, and runs the script in the
// module directory. It returns the exit status and the output.
func (m coverageModule) run(t *testing.T) (int, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.test/" + m.name + "\n\ngo 1.21\n",
	}
	for name, text := range m.files {
		files[name] = text
	}
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(t.TempDir(), "coverage.sh")
	if err := os.WriteFile(script, []byte(coverageScriptText(t, m.table)), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	} else if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}

const (
	normalGo = "package norm\n\nfunc Add(a, b int) int { return a + b }\n"

	normalTest = "package norm\n\nimport \"testing\"\n\n" +
		"func TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"Add\")\n\t}\n}\n"

	// exitTest ends the test binary before go writes the cover profile.
	exitTest = "package decl\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n" +
		"func TestMain(m *testing.M) { os.Exit(0) }\n"

	declTable = "decl nostmts\nnorm 50\n"
)

// normalFiles are the files of a normal package above its floor.
var normalFiles = map[string]string{
	"norm/norm.go":      normalGo,
	"norm/norm_test.go": normalTest,
}

func withNormal(files map[string]string) map[string]string {
	for name, text := range normalFiles {
		files[name] = text
	}
	return files
}

func TestCoverageNostmtsDeclarationsOnly(t *testing.T) {
	m := coverageModule{
		name:  "casea",
		table: declTable,
		files: withNormal(map[string]string{
			"decl/decl.go": "package decl\n\nconst A = 1\n\nvar B = \"b\"\n\ntype C struct{ D int }\n",
		}),
	}
	rc, out := m.run(t)
	if rc != 0 {
		t.Errorf("exit %d, want 0: %s", rc, out)
	}
	if !strings.Contains(out, "coverage: decl has no statements") {
		t.Errorf("no line for the package without statements: %s", out)
	}
}

func TestCoverageNostmtsStatementsWithExit(t *testing.T) {
	m := coverageModule{
		name:  "caseb",
		table: declTable,
		files: withNormal(map[string]string{
			"decl/decl.go":           "package decl\n\nfunc F() int {\n\tx := 1\n\treturn x\n}\n",
			"decl/decl_main_test.go": exitTest,
		}),
	}
	rc, out := m.run(t)
	if rc != 1 {
		t.Errorf("exit %d, want 1: %s", rc, out)
	}
	if !strings.Contains(out, "coverage FAIL:") || !strings.Contains(out, "decl") {
		t.Errorf("no failure line that names the package: %s", out)
	}
	if strings.Contains(out, "decl has no statements") {
		t.Errorf("the gate takes the package as one with no statements: %s", out)
	}
}

func TestCoverageNostmtsZeroCountTextInSource(t *testing.T) {
	// The raw string has the text of an empty cover declaration. The gate
	// must not read it as the declaration that go tool cover appends.
	src := "package decl\n\nfunc F() int {\n\tx := 1\n\treturn x\n}\n\n" +
		"// \tCount     [0]uint32\n" +
		"const text = `\nvar GoCover = struct {\n\tCount     [0]uint32\n}\n`\n"
	m := coverageModule{
		name:  "casec",
		table: declTable,
		files: withNormal(map[string]string{
			"decl/decl.go":           src,
			"decl/decl_main_test.go": exitTest,
		}),
	}
	rc, out := m.run(t)
	if rc != 1 {
		t.Errorf("exit %d, want 1: %s", rc, out)
	}
	if !strings.Contains(out, "coverage FAIL:") || strings.Contains(out, "has no statements") {
		t.Errorf("the text in the source makes the package pass: %s", out)
	}
}

func TestCoverageNostmtsEmptyFunctionWithExit(t *testing.T) {
	m := coverageModule{
		name:  "cased",
		table: declTable,
		files: withNormal(map[string]string{
			"decl/decl.go":           "package decl\n\nfunc F() {}\n",
			"decl/decl_main_test.go": exitTest,
		}),
	}
	rc, out := m.run(t)
	if rc != 1 {
		t.Errorf("exit %d, want 1: %s", rc, out)
	}
	if !strings.Contains(out, "coverage FAIL:") || !strings.Contains(out, "decl") {
		t.Errorf("no failure line that names the package: %s", out)
	}
	if strings.Contains(out, "has statements") || strings.Contains(out, "has no statements") {
		t.Errorf("the line is wrong for a block with no statements: %s", out)
	}
	if !strings.Contains(out, "cover block") {
		t.Errorf("the line does not name a cover block: %s", out)
	}
}

func TestCoverageNostmtsProfileHasLine(t *testing.T) {
	m := coverageModule{
		name:  "casee",
		table: declTable,
		files: withNormal(map[string]string{
			"decl/decl.go": "package decl\n\nfunc F() int {\n\tx := 1\n\treturn x\n}\n",
			"decl/decl_test.go": "package decl\n\nimport \"testing\"\n\n" +
				"func TestF(t *testing.T) {\n\tif F() != 1 {\n\t\tt.Fatal(\"F\")\n\t}\n}\n",
		}),
	}
	rc, out := m.run(t)
	if rc != 1 {
		t.Errorf("exit %d, want 1: %s", rc, out)
	}
	const want = "coverage FAIL: decl is marked nostmts but the profile has a line for it"
	if !strings.Contains(out, want) {
		t.Errorf("output does not have %q: %s", want, out)
	}
}
