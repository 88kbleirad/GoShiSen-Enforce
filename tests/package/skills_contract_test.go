package package_test

// Guard for the imported agent skills in .claude/skills.
//
// The skills are advisory documentation: they must load under omp's
// directory/name contract, stay pinned to the reviewed upstream revision and
// license, and never be wired into the build or CI.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// importedSkillCount is a review gate: changing the import set must update
// .claude/skills/README.md and this constant in the same PR.
const importedSkillCount = 15

func importedSkillsDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(repoRoot(t), ".claude", "skills")
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("no imported skills: %v", err)
	}
	return dir
}

func TestImportedSkillsLoadAndStayPinned(t *testing.T) {
	dir := importedSkillsDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	loaded := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, entry.Name(), "SKILL.md"))
		if err != nil {
			t.Errorf("%s: %v", entry.Name(), err)
			continue
		}
		if name := skillFrontmatterName(string(body)); name != entry.Name() {
			t.Errorf("%s: SKILL.md name %q does not match its directory; omp keys skills by directory", entry.Name(), name)
		}
		loaded++
	}
	if loaded != importedSkillCount {
		t.Errorf("imported skills = %d, want %d; review the import and update README.md and this guard", loaded, importedSkillCount)
	}

	source, err := os.ReadFile(filepath.Join(dir, "SOURCE"))
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`^https://github\.com/alirezarezvani/claude-skills/tree/[0-9a-f]{40}\n?$`)
	if !pin.Match(source) {
		t.Errorf("SOURCE must pin the reviewed upstream commit, got %q", source)
	}
	license, err := os.ReadFile(filepath.Join(dir, "LICENSE"))
	if err != nil || !strings.HasPrefix(string(license), "MIT License") {
		t.Errorf("LICENSE must preserve the upstream MIT license: %v", err)
	}
}

// skillFrontmatterName returns the single-line `name:` value from the YAML
// frontmatter, which omp uses to key the skill.
func skillFrontmatterName(body string) string {
	parts := strings.Split(body, "---")
	if len(parts) < 3 {
		return ""
	}
	for _, line := range strings.Split(parts[1], "\n") {
		name, ok := strings.CutPrefix(strings.TrimSpace(line), "name:")
		if !ok {
			continue
		}
		return strings.Trim(strings.TrimSpace(name), `"'`)
	}
	return ""
}

// TestAgentGovernanceCoversImportedSkills pins the project rules that keep the
// imported skills advisory. Weakening or deleting a rule must fail in the same
// PR that would otherwise silently drop the restriction.
func TestAgentGovernanceCoversImportedSkills(t *testing.T) {
	importedSkillsDir(t)
	body, err := os.ReadFile(filepath.Join(repoRoot(t), "AGENTS.md"))
	if err != nil {
		t.Fatalf("governing agent instructions must exist: %v", err)
	}
	text := string(body)
	for _, want := range []string{
		"never authorize", // advisory, not authorization
		"Maintainer approval gates cannot be overridden",
		"never bypasses a security or CI gate for an emergency",
		"Authorization required", // network, infra, privileged, deploy
		"infrastructure changes or provisioning of any kind",
		"privileged commands",
		"Do not disable TLS verification",
		"Never print, copy or paste the matched credential value",
		"No skill script is invoked by CI or the build",
		"Commits, pushes, merges, tags and releases follow this repository",
		"not a runtime sandbox",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("AGENTS.md must state %q", want)
		}
	}

	// Task subagents drop AGENTS.md, so the hard rules also live as a sticky
	// rule that still reaches them.
	rules, err := os.ReadFile(filepath.Join(repoRoot(t), ".omp", "RULES.md"))
	if err != nil {
		t.Fatalf("sticky rules must exist for subagents: %v", err)
	}
	for _, want := range []string{"advisory", "never authorize", "approval gates", "TLS verification"} {
		if !strings.Contains(string(rules), want) {
			t.Errorf(".omp/RULES.md must state %q", want)
		}
	}
}

func TestImportedSkillsAreNotWiredIntoBuildOrCI(t *testing.T) {
	importedSkillsDir(t)
	root := repoRoot(t)
	for _, target := range []string{
		filepath.Join(root, "Makefile"),
		filepath.Join(root, "scripts"),
		filepath.Join(root, ".github", "workflows"),
	} {
		err := filepath.WalkDir(target, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(body), ".claude/skills") {
				t.Errorf("%s references .claude/skills; imported skills must stay out of the build and CI", path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", target, err)
		}
	}
}
