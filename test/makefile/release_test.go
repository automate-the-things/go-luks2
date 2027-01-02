// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package makefile

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeAgentGit stands in for agent-git.sh: it drops the repository argument and runs git unsigned.
const fakeAgentGit = `#!/bin/sh
shift
exec git "$@"
`

// The list of approved breaks and its directory.
const (
	surfaceDir     = "docs/public-surface-stability"
	approvedBreaks = surfaceDir + "/approved-breaks.json"
)

// gitEnv is base with a test identity and without the host's git configuration.
func gitEnv(base []string) []string {
	return append(base,
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
}

// gitIn runs git in dir with gitEnv and fails the test on error.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitInEnv(t, dir, gitEnv(os.Environ()), args...)
}

// gitInEnv is gitIn with env as the whole environment.
func gitInEnv(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(lookPath(t, "git"), args...) // #nosec G204 -- git is resolved from PATH; arguments are test constants
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// noBackgroundMaintenance turns off git's detached auto-maintenance in repo, so it cannot write after t.TempDir is removed.
func noBackgroundMaintenance(t *testing.T, repo string) {
	t.Helper()
	for _, kv := range [][2]string{
		{"maintenance.auto", "false"},
		{"maintenance.autoDetach", "false"},
		{"gc.auto", "0"},
		{"gc.autoDetach", "false"},
	} {
		gitIn(t, repo, "config", kv[0], kv[1])
	}
}

// releaseFixture is a throwaway repository on main with the real Makefile, a VERSION file, a CHANGELOG with a section per version and a bare remote named dev; it returns the work tree, the remote and the agent-git stand-in.
func releaseFixture(t *testing.T, version string, sections ...string) (work, remote, agentGit string) {
	t.Helper()
	root := repoRoot(t)
	base := t.TempDir()
	work = filepath.Join(base, "work")
	remote = filepath.Join(base, "remote.git")
	for _, d := range []string{work, filepath.Join(work, "changelog.d"), filepath.Join(work, surfaceDir)} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	mk, err := os.ReadFile(filepath.Join(root, "Makefile")) // #nosec G304 -- the repository's own Makefile
	if err != nil {
		t.Fatal(err)
	}
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod")) // #nosec G304 -- the repository's own go.mod; the Makefile binds its toolchain to it
	if err != nil {
		t.Fatal(err)
	}
	pins, err := os.ReadFile(filepath.Join(root, "build/docker/devcontainer/tool-pins.env")) // #nosec G304 -- the repository's own tool pin file; the Makefile includes it
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "build/docker/devcontainer"), 0o750); err != nil {
		t.Fatal(err)
	}
	changelog := "# Changelog\n\n"
	for _, s := range sections {
		changelog += "## [" + s + "] - 2026-01-01\n\n- entry\n\n"
	}
	files := map[string]string{
		"Makefile": string(mk),
		"go.mod":   string(gomod),
		"build/docker/devcontainer/tool-pins.env": string(pins),
		"VERSION":               version + "\n",
		"CHANGELOG.md":          changelog,
		"changelog.d/README.md": "fragments\n",
		approvedBreaks:          "{\n  \"frozen\": false,\n  \"breaks\": [],\n  \"released\": []\n}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(work, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	agentGit = filepath.Join(base, "agent-git.sh")
	if err := os.WriteFile(agentGit, []byte(fakeAgentGit), 0o700); err != nil { // #nosec G306 -- an executable test stub in a temp dir
		t.Fatal(err)
	}
	gitIn(t, base, "init", "-q", "--bare", remote)
	gitIn(t, work, "init", "-q", "-b", "main")
	noBackgroundMaintenance(t, remote)
	noBackgroundMaintenance(t, work)
	gitIn(t, work, "remote", "add", "dev", remote)
	gitIn(t, work, "add", ".")
	gitIn(t, work, "commit", "-q", "-m", "fixture")
	return work, remote, agentGit
}

// targetFor names the one release target that cuts version's kind.
func targetFor(version string) string {
	switch {
	case strings.HasSuffix(version, "-alpha"):
		return "release-alpha"
	case strings.Contains(version, "-rc."):
		return "release-candidate"
	default:
		return "release"
	}
}

// runTarget runs make in the fixture with args, the targets and variables of one command line, returning output and success.
func runTarget(t *testing.T, work, agentGit string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command(lookPath(t, "make"), append(args, "AGENT_GIT="+agentGit)...) // #nosec G204 -- make is resolved from PATH; arguments are test values
	cmd.Dir = work
	cmd.Env = gitEnv(environ(nil, nil))
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// runRelease cuts version with the target for its own kind.
func runRelease(t *testing.T, work, agentGit, version string) (string, bool) {
	t.Helper()
	return runTarget(t, work, agentGit, targetFor(version), "VERSION="+version)
}

// TestReleaseAcceptsAlphaRCAndFinalVersions: the recipe was alpha-only, so the
// 1.0.0-rc.1 release could not be cut at all.
func TestReleaseAcceptsAlphaRCAndFinalVersions(t *testing.T) {
	// v0.3.2-alpha, v1.0.0-rc.4 and v1.0.0 are cut, one per target, by
	// TestEachReleaseTargetCutsOnlyItsOwnKind; these are the other shapes.
	for _, v := range []string{"v1.0.0-rc.12", "v1.2.3"} {
		t.Run(v, func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "0.0.0", strings.TrimPrefix(v, "v"))
			if out, ok := runRelease(t, work, agentGit, v); !ok {
				t.Fatalf("make release VERSION=%s failed:\n%s", v, out)
			}
			if got := gitIn(t, remote, "tag", "--list", v); got != v {
				t.Errorf("tag %s was not pushed to the remote (got %q)", v, got)
			}
			ver, err := os.ReadFile(filepath.Join(work, "VERSION")) // #nosec G304 -- fixture path
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(ver)); got != strings.TrimPrefix(v, "v") {
				t.Errorf("VERSION = %q, want %q", got, strings.TrimPrefix(v, "v"))
			}
		})
	}
}

// TestReleaseIsIdempotentWhenVERSIONAlreadyMatches: an already-matching VERSION does not make an empty commit fail.
func TestReleaseIsIdempotentWhenVERSIONAlreadyMatches(t *testing.T) {
	work, remote, agentGit := releaseFixture(t, "1.0.0-rc.1", "1.0.0-rc.1")
	before := gitIn(t, work, "rev-parse", "HEAD")
	if out, ok := runRelease(t, work, agentGit, "v1.0.0-rc.1"); !ok {
		t.Fatalf("make release failed with VERSION already matching:\n%s", out)
	}
	if after := gitIn(t, work, "rev-parse", "HEAD"); after != before {
		t.Errorf("HEAD moved from %s to %s: a matching VERSION must not be re-committed", before, after)
	}
	if got := gitIn(t, remote, "tag", "--list", "v1.0.0-rc.1"); got != "v1.0.0-rc.1" {
		t.Errorf("tag not pushed (got %q)", got)
	}
}

// TestReleaseCommitsVERSIONWhenItDiffers keeps the original behavior.
func TestReleaseCommitsVERSIONWhenItDiffers(t *testing.T) {
	work, _, agentGit := releaseFixture(t, "0.9.0", "1.0.0")
	before := gitIn(t, work, "rev-parse", "HEAD")
	if out, ok := runRelease(t, work, agentGit, "v1.0.0"); !ok {
		t.Fatalf("make release failed:\n%s", out)
	}
	if after := gitIn(t, work, "rev-parse", "HEAD"); after == before {
		t.Error("VERSION changed but no release commit was made")
	}
	if msg := gitIn(t, work, "log", "-1", "--format=%s"); msg != "chore(release): v1.0.0" {
		t.Errorf("release commit subject = %q", msg)
	}
}

// TestReleaseRefusesMalformedVersions pins the grammar guard.
func TestReleaseRefusesMalformedVersions(t *testing.T) {
	for _, v := range []string{"1.0.0", "v1.0", "v01.0.0", "v1.0.0-rc", "v1.0.0-rc.0", "v1.0.0-rc.01", "v1.0.0-beta", "v1.0.0-alpha.1", "v1.0.0-rc.1-x"} {
		t.Run(v, func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "0.0.0", strings.TrimPrefix(v, "v"))
			out, ok := runRelease(t, work, agentGit, v)
			if ok {
				t.Fatalf("make release VERSION=%s succeeded; want refusal:\n%s", v, out)
			}
			if !strings.Contains(out, "not of the form") {
				t.Errorf("refusal does not name the grammar:\n%s", out)
			}
			if got := gitIn(t, remote, "tag", "--list"); got != "" {
				t.Errorf("a tag was pushed despite the refusal: %q", got)
			}
		})
	}
}

// TestReleaseKeepsItsGuards: the generalised recipe still refuses a duplicate
// tag, a missing changelog section and unassembled fragments.
func TestReleaseKeepsItsGuards(t *testing.T) {
	t.Run("duplicate tag", func(t *testing.T) {
		work, _, agentGit := releaseFixture(t, "1.0.0-rc.1", "1.0.0-rc.1")
		gitIn(t, work, "tag", "v1.0.0-rc.1")
		out, ok := runRelease(t, work, agentGit, "v1.0.0-rc.1")
		if ok || !strings.Contains(out, "already exists") {
			t.Fatalf("duplicate tag not refused (ok=%v):\n%s", ok, out)
		}
	})
	t.Run("no changelog section", func(t *testing.T) {
		work, _, agentGit := releaseFixture(t, "1.0.0-rc.1")
		out, ok := runRelease(t, work, agentGit, "v1.0.0-rc.1")
		if ok || !strings.Contains(out, "no \"## [1.0.0-rc.1]\" section heading") {
			t.Fatalf("missing CHANGELOG section not refused (ok=%v):\n%s", ok, out)
		}
	})
	t.Run("unassembled fragment", func(t *testing.T) {
		work, _, agentGit := releaseFixture(t, "1.0.0-rc.1", "1.0.0-rc.1")
		if err := os.WriteFile(filepath.Join(work, "changelog.d", "1-x.md"), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, work, "add", ".")
		gitIn(t, work, "commit", "-q", "-m", "frag")
		out, ok := runRelease(t, work, agentGit, "v1.0.0-rc.1")
		if ok || !strings.Contains(out, "unassembled fragments") {
			t.Fatalf("fragment not refused (ok=%v):\n%s", ok, out)
		}
	})
	t.Run("not on main", func(t *testing.T) {
		work, _, agentGit := releaseFixture(t, "1.0.0-rc.1", "1.0.0-rc.1")
		gitIn(t, work, "checkout", "-q", "-b", "side")
		out, ok := runRelease(t, work, agentGit, "v1.0.0-rc.1")
		if ok || !strings.Contains(out, "releases are cut from main") {
			t.Fatalf("non-main branch not refused (ok=%v):\n%s", ok, out)
		}
	})
}

// releaseTargets are the three kinds' targets, each with a version of its kind.
var releaseTargets = []struct{ target, version string }{
	{"release-alpha", "v0.3.2-alpha"},
	{"release-candidate", "v1.0.0-rc.4"},
	{"release", "v1.0.0"},
}

// TestEachReleaseTargetCutsOnlyItsOwnKind: one target per kind. Each target
// cuts its own kind and refuses the other two, and the refusal names the target
// that does cut the kind.
func TestEachReleaseTargetCutsOnlyItsOwnKind(t *testing.T) {
	for _, tgt := range releaseTargets {
		for _, v := range releaseTargets {
			t.Run(tgt.target+"/"+v.version, func(t *testing.T) {
				work, remote, agentGit := releaseFixture(t, "0.0.0", strings.TrimPrefix(v.version, "v"))
				head := gitIn(t, work, "rev-parse", "HEAD")
				out, ok := runTarget(t, work, agentGit, tgt.target, "VERSION="+v.version)
				if tgt.target == v.target {
					if !ok {
						t.Fatalf("make %s VERSION=%s failed:\n%s", tgt.target, v.version, out)
					}
					if got := gitIn(t, remote, "tag", "--list", v.version); got != v.version {
						t.Errorf("tag %s was not pushed (got %q)", v.version, got)
					}
					return
				}
				if ok {
					t.Fatalf("make %s VERSION=%s succeeded; want refusal:\n%s", tgt.target, v.version, out)
				}
				if want := "Use: make " + v.target + " VERSION=" + v.version; !strings.Contains(out, want) {
					t.Errorf("refusal does not name %q:\n%s", want, out)
				}
				// Refused before anything is written.
				if got := gitIn(t, work, "rev-parse", "HEAD"); got != head {
					t.Errorf("HEAD moved from %s to %s on a refusal", head, got)
				}
				if got := gitIn(t, work, "tag", "--list"); got != "" {
					t.Errorf("a local tag was cut on a refusal: %q", got)
				}
				if got := gitIn(t, remote, "tag", "--list"); got != "" {
					t.Errorf("a tag was pushed on a refusal: %q", got)
				}
				if got := gitIn(t, work, "status", "--porcelain"); got != "" {
					t.Errorf("the tree was written on a refusal: %q", got)
				}
			})
		}
	}
}

// TestReleaseKindCheckComesBeforeTheRepositoryGuards: a wrong kind is refused
// for being the wrong kind even where the repository guards would also fire, so
// the message names the right target rather than a symptom.
func TestReleaseKindCheckComesBeforeTheRepositoryGuards(t *testing.T) {
	work, _, agentGit := releaseFixture(t, "1.0.0-rc.4", "1.0.0-rc.4")
	gitIn(t, work, "checkout", "-q", "-b", "side")
	out, ok := runTarget(t, work, agentGit, "release", "VERSION=v1.0.0-rc.4")
	if ok || !strings.Contains(out, "Use: make release-candidate VERSION=v1.0.0-rc.4") {
		t.Fatalf("wrong kind off main not refused as a wrong kind (ok=%v):\n%s", ok, out)
	}
}

// TestReleaseTargetsKeepTheirOwnKindWhenNamedTogether: the targets share one
// recipe body, not one run, so naming two of them cannot clear one's kind check
// with the other's.
func TestReleaseTargetsKeepTheirOwnKindWhenNamedTogether(t *testing.T) {
	work, remote, agentGit := releaseFixture(t, "0.0.0", "1.0.0")
	out, ok := runTarget(t, work, agentGit, "release-candidate", "release", "VERSION=v1.0.0")
	if ok || !strings.Contains(out, "Use: make release VERSION=v1.0.0") {
		t.Fatalf("release-candidate cut a final release (ok=%v):\n%s", ok, out)
	}
	if got := gitIn(t, remote, "tag", "--list"); got != "" {
		t.Errorf("a tag was pushed: %q", got)
	}
}

// TestReleaseTargetsRequireAnExplicitVersion: release-candidate and release
// never guess a version. release-alpha derives one from the alpha tags, so the
// fixture here has none and it refuses; each names itself in the refusal.
func TestReleaseTargetsRequireAnExplicitVersion(t *testing.T) {
	for _, tgt := range releaseTargets {
		t.Run(tgt.target, func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "0.0.0", "0.0.0")
			out, ok := runTarget(t, work, agentGit, tgt.target)
			if ok || !strings.Contains(out, "state the version explicitly: make "+tgt.target+" VERSION=") {
				t.Fatalf("missing VERSION not refused by %s (ok=%v):\n%s", tgt.target, ok, out)
			}
			if got := gitIn(t, remote, "tag", "--list"); got != "" {
				t.Errorf("a tag was pushed: %q", got)
			}
		})
	}
}

// tagFixture creates each tag on the fixture's HEAD and publishes it to the
// remote. A tag in remoteOnly is then deleted from the work tree, so only the
// remote knows it.
func tagFixture(t *testing.T, work string, tags, remoteOnly []string) {
	t.Helper()
	for _, tag := range tags {
		gitIn(t, work, "tag", tag)
		gitIn(t, work, "push", "-q", "dev", "refs/tags/"+tag)
	}
	for _, tag := range remoteOnly {
		gitIn(t, work, "tag", "-d", tag)
	}
}

// remoteTags lists the remote's tags, one per line.
func remoteTags(t *testing.T, remote string) []string {
	t.Helper()
	out := gitIn(t, remote, "tag", "--list")
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

// TestReleaseAlphaDerivesTheNextPatchFromTheHighestAlphaTag: without VERSION, release-alpha uses PATCH + 1 of the numerically highest local or remote alpha tag.
func TestReleaseAlphaDerivesTheNextPatchFromTheHighestAlphaTag(t *testing.T) {
	cases := []struct {
		name       string
		tags       []string
		remoteOnly []string
		want       string
	}{
		{"highest by number", []string{"v0.3.9-alpha", "v0.3.10-alpha", "v0.2.99-alpha"}, nil, "v0.3.11-alpha"},
		{"highest on the remote only", []string{"v0.3.1-alpha", "v0.3.2-alpha"}, []string{"v0.3.2-alpha"}, "v0.3.3-alpha"},
		{"highest in the checkout only", []string{"v0.3.1-alpha"}, nil, "v0.3.6-alpha"},
		{"lower rc and final do not matter", []string{"v0.4.0-alpha", "v0.3.0-rc.2", "v0.3.0"}, nil, "v0.4.1-alpha"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "0.0.0", strings.TrimPrefix(c.want, "v"))
			tagFixture(t, work, c.tags, c.remoteOnly)
			if c.name == "highest in the checkout only" {
				gitIn(t, work, "tag", "v0.3.5-alpha") // never pushed: only this checkout knows it
			}
			before := remoteTags(t, remote)
			out, ok := runTarget(t, work, agentGit, "release-alpha")
			if !ok {
				t.Fatalf("make release-alpha failed:\n%s", out)
			}
			if want := "Next alpha: " + c.want + " "; !strings.Contains(out, want) {
				t.Errorf("output does not announce %q before writing:\n%s", want, out)
			}
			if got := gitIn(t, remote, "tag", "--list", c.want); got != c.want {
				t.Errorf("tag %s was not pushed (got %q)", c.want, got)
			}
			if got := len(remoteTags(t, remote)); got != len(before)+1 {
				t.Errorf("remote holds %d tags, want %d: exactly one is cut", got, len(before)+1)
			}
			ver, err := os.ReadFile(filepath.Join(work, "VERSION")) // #nosec G304 -- fixture path
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(ver)); got != strings.TrimPrefix(c.want, "v") {
				t.Errorf("VERSION = %q, want %q", got, strings.TrimPrefix(c.want, "v"))
			}
		})
	}
}

// TestReleaseAlphaPrefersAnExplicitVersion: an explicit VERSION is cut as given, and other kinds are refused.
func TestReleaseAlphaPrefersAnExplicitVersion(t *testing.T) {
	t.Run("explicit alpha wins", func(t *testing.T) {
		work, remote, agentGit := releaseFixture(t, "0.0.0", "0.4.0-alpha", "0.3.2-alpha")
		tagFixture(t, work, []string{"v0.3.1-alpha"}, nil)
		out, ok := runTarget(t, work, agentGit, "release-alpha", "VERSION=v0.4.0-alpha")
		if !ok {
			t.Fatalf("make release-alpha VERSION=v0.4.0-alpha failed:\n%s", out)
		}
		if strings.Contains(out, "Next alpha:") {
			t.Errorf("derived a version although VERSION was given:\n%s", out)
		}
		if got := gitIn(t, remote, "tag", "--list", "v0.4.0-alpha"); got != "v0.4.0-alpha" {
			t.Errorf("tag v0.4.0-alpha was not pushed (got %q)", got)
		}
		if got := gitIn(t, remote, "tag", "--list", "v0.3.2-alpha"); got != "" {
			t.Errorf("the derived version %q was cut as well", got)
		}
	})
	t.Run("empty VERSION derives", func(t *testing.T) {
		work, remote, agentGit := releaseFixture(t, "0.0.0", "0.3.2-alpha")
		tagFixture(t, work, []string{"v0.3.1-alpha"}, nil)
		if out, ok := runTarget(t, work, agentGit, "release-alpha", "VERSION="); !ok {
			t.Fatalf("make release-alpha VERSION= failed:\n%s", out)
		}
		if got := gitIn(t, remote, "tag", "--list", "v0.3.2-alpha"); got != "v0.3.2-alpha" {
			t.Errorf("tag v0.3.2-alpha was not pushed (got %q)", got)
		}
	})
	t.Run("other kinds still refused", func(t *testing.T) {
		work, remote, agentGit := releaseFixture(t, "0.0.0", "1.0.0-rc.4")
		tagFixture(t, work, []string{"v0.3.1-alpha"}, nil)
		out, ok := runTarget(t, work, agentGit, "release-alpha", "VERSION=v1.0.0-rc.4")
		if ok || !strings.Contains(out, "Use: make release-candidate VERSION=v1.0.0-rc.4") {
			t.Fatalf("an rc was not refused by release-alpha (ok=%v):\n%s", ok, out)
		}
		if got := remoteTags(t, remote); !slices.Equal(got, []string{"v0.3.1-alpha"}) {
			t.Errorf("remote tags changed on a refusal: %q", got)
		}
	})
}

// TestReleaseAlphaRefusesWhenThereIsNoAlphaTagToCountFrom: nothing to derive
// from, so it prints the explicit form instead of inventing a version. An rc or
// a final release is not an alpha tag to count from.
func TestReleaseAlphaRefusesWhenThereIsNoAlphaTagToCountFrom(t *testing.T) {
	for _, tags := range [][]string{nil, {"v1.0.0-rc.3", "v0.9.0"}} {
		t.Run(strings.Join(tags, ","), func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "0.0.0", "0.0.1-alpha", "1.0.0-rc.4")
			tagFixture(t, work, tags, nil)
			out, ok := runTarget(t, work, agentGit, "release-alpha")
			if ok {
				t.Fatalf("make release-alpha succeeded with no alpha tag:\n%s", out)
			}
			for _, want := range []string{"no vX.Y.Z-alpha tag exists", "state the version explicitly: make release-alpha VERSION=vX.Y.Z-alpha"} {
				if !strings.Contains(out, want) {
					t.Errorf("refusal does not say %q:\n%s", want, out)
				}
			}
			if got := remoteTags(t, remote); !slices.Equal(got, slices.Sorted(slices.Values(tags))) {
				t.Errorf("remote tags changed on a refusal: %q", got)
			}
		})
	}
}

// TestReleaseAlphaNeverDerivesAVersionAtOrBelowAnExistingTag: semver order, not
// the alpha count alone, decides. A final release outranks the alpha of the same
// X.Y.Z and every lower alpha. Local and remote-only tags both count. Every case
// is refused with nothing written, and the refusal names the first alpha above
// the final release, the one the push job makes from the same tags.
func TestReleaseAlphaNeverDerivesAVersionAtOrBelowAnExistingTag(t *testing.T) {
	cases := []struct {
		name       string
		tags       []string
		remoteOnly []string
		blocker    string
		above      string
	}{
		{"final of the same X.Y.Z, remote only", []string{"v0.3.1-alpha", "v0.3.2"}, []string{"v0.3.2"}, "v0.3.2", "v0.3.3-alpha"},
		{"final of a higher X.Y.Z, remote only", []string{"v0.9.5-alpha", "v1.2.0"}, []string{"v1.2.0"}, "v1.2.0", "v1.2.1-alpha"},
		{"final with its candidate", []string{"v1.0.9-alpha", "v1.1.0-rc.1", "v1.1.0"}, nil, "v1.1.0", "v1.1.1-alpha"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "0.0.0", "0.3.2-alpha", "0.9.6-alpha", "1.0.10-alpha")
			tagFixture(t, work, c.tags, c.remoteOnly)
			head := gitIn(t, work, "rev-parse", "HEAD")
			out, ok := runTarget(t, work, agentGit, "release-alpha")
			if ok {
				t.Fatalf("make release-alpha succeeded; want refusal:\n%s", out)
			}
			for _, want := range []string{"does not outrank the existing tag " + c.blocker + " ", "The next alpha above it is " + c.above + ".", "state the version explicitly: make release-alpha VERSION=vX.Y.Z-alpha"} {
				if !strings.Contains(out, want) {
					t.Errorf("refusal does not say %q:\n%s", want, out)
				}
			}
			if got := gitIn(t, work, "rev-parse", "HEAD"); got != head {
				t.Errorf("HEAD moved from %s to %s on a refusal", head, got)
			}
			if got := remoteTags(t, remote); !slices.Equal(got, slices.Sorted(slices.Values(c.tags))) {
				t.Errorf("remote tags changed on a refusal: %q", got)
			}
		})
	}
}

// TestReleaseAlphaLeavesCandidatesOut: a release candidate, local or on the
// remote only, neither moves the alpha line nor stops it, as in the push job.
func TestReleaseAlphaLeavesCandidatesOut(t *testing.T) {
	cases := []struct {
		name       string
		tags       []string
		remoteOnly []string
		want       string
	}{
		{"candidate above the alphas", []string{"v1.0.9-alpha", "v1.1.0-rc.1"}, nil, "v1.0.10-alpha"},
		{"candidate of the same X.Y.Z", []string{"v0.3.1-alpha", "v0.3.2-rc.1"}, nil, "v0.3.2-alpha"},
		{"candidate of a higher X.Y.Z, remote only", []string{"v0.9.5-alpha", "v1.0.0-rc.3"}, []string{"v1.0.0-rc.3"}, "v0.9.6-alpha"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			work, remote, agentGit := releaseFixture(t, "1.1.0-rc.1", strings.TrimPrefix(c.want, "v"))
			tagFixture(t, work, c.tags, c.remoteOnly)
			out, ok := runTarget(t, work, agentGit, "release-alpha")
			if !ok {
				t.Fatalf("make release-alpha failed:\n%s", out)
			}
			if want := "Next alpha: " + c.want + " "; !strings.Contains(out, want) {
				t.Errorf("output does not announce %q:\n%s", want, out)
			}
			if got, want := remoteTags(t, remote), slices.Sorted(slices.Values(append(c.tags, c.want))); !slices.Equal(got, want) {
				t.Errorf("remote tags = %q, want %q", got, want)
			}
		})
	}
}

// TestReleaseAlphaRunsEveryGuardOnTheDerivedVersion: the derived version goes
// through the same guards as a typed one, so a missing CHANGELOG section, a
// side branch or an unreachable remote refuses it with nothing cut.
func TestReleaseAlphaRunsEveryGuardOnTheDerivedVersion(t *testing.T) {
	t.Run("no changelog section", func(t *testing.T) {
		work, remote, agentGit := releaseFixture(t, "0.0.0", "0.3.1-alpha")
		tagFixture(t, work, []string{"v0.3.1-alpha"}, nil)
		out, ok := runTarget(t, work, agentGit, "release-alpha")
		if ok || !strings.Contains(out, "no \"## [0.3.2-alpha]\" section heading") {
			t.Fatalf("missing CHANGELOG section not refused (ok=%v):\n%s", ok, out)
		}
		if got := remoteTags(t, remote); !slices.Equal(got, []string{"v0.3.1-alpha"}) {
			t.Errorf("remote tags changed on a refusal: %q", got)
		}
	})
	t.Run("not on main", func(t *testing.T) {
		work, _, agentGit := releaseFixture(t, "0.0.0", "0.3.2-alpha")
		tagFixture(t, work, []string{"v0.3.1-alpha"}, nil)
		gitIn(t, work, "checkout", "-q", "-b", "side")
		out, ok := runTarget(t, work, agentGit, "release-alpha")
		if ok || !strings.Contains(out, "releases are cut from main") {
			t.Fatalf("non-main branch not refused (ok=%v):\n%s", ok, out)
		}
	})
	t.Run("unreachable remote", func(t *testing.T) {
		work, _, agentGit := releaseFixture(t, "0.0.0", "0.3.2-alpha")
		tagFixture(t, work, []string{"v0.3.1-alpha"}, nil)
		gitIn(t, work, "remote", "set-url", "dev", filepath.Join(t.TempDir(), "absent.git"))
		out, ok := runTarget(t, work, agentGit, "release-alpha")
		if ok || !strings.Contains(out, "could not list the tags") {
			t.Fatalf("unreachable remote not refused (ok=%v):\n%s", ok, out)
		}
		if got := gitIn(t, work, "tag", "--list", "v0.3.2-alpha"); got != "" {
			t.Errorf("a version was derived from local tags alone and cut: %q", got)
		}
	})
}

// TestReleaseFixtureLeavesNoGitRunning: no git the fixture or the recipe runs
// starts automatic maintenance, in the work tree or in the remote, so nothing
// is left writing either repository when the test returns. git's trace2 log
// names every child a git process starts, including one it detaches.
func TestReleaseFixtureLeavesNoGitRunning(t *testing.T) {
	trace := filepath.Join(t.TempDir(), "trace2.json")
	t.Setenv("GIT_TRACE2_EVENT", trace)
	work, _, agentGit := releaseFixture(t, "0.9.0", "1.0.0")
	if out, ok := runRelease(t, work, agentGit, "v1.0.0"); !ok {
		t.Fatalf("make release failed:\n%s", out)
	}

	log, err := os.ReadFile(trace) // #nosec G304 -- a path in the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	starts := 0
	for _, line := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		var event struct {
			Event string   `json:"event"`
			Argv  []string `json:"argv"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("trace2 line %q: %v", line, err)
		}
		if event.Event != "start" {
			continue
		}
		starts++
		if slices.Contains(event.Argv, "maintenance") || slices.Contains(event.Argv, "gc") {
			t.Errorf("git started %q, which outlives the command that started it", strings.Join(event.Argv, " "))
		}
	}
	if starts == 0 {
		t.Fatal("the trace2 log records no git at all; it cannot show that none ran maintenance")
	}
}

// writeFixture writes files, by path below work.
func writeFixture(t *testing.T, work string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		file := filepath.Join(work, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// readFixture returns the file at name below work.
func readFixture(t *testing.T, work, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(work, filepath.FromSlash(name))) // #nosec G304 -- fixture path
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// assembleFixture is releaseFixture at release 1.0.0 with two fragments, the
// real surfacecompat and a frozen tree whose release had the function Open,
// which is gone. breaks is the JSON of the approved breaks.
func assembleFixture(t *testing.T, breaks string) (work, agentGit string) {
	t.Helper()
	work, _, agentGit = releaseFixture(t, "1.0.0", "1.0.0")
	tool := filepath.Join(repoRoot(t), "test/tools/surfacecompat")
	sources, err := filepath.Glob(filepath.Join(tool, "*.go"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("no source of surfacecompat: %v", err)
	}
	files := map[string]string{
		"changelog.d/a.md":                                "### Fixed\n\n- **a**: one.\n",
		"changelog.d/b.md":                                "### Added\n\n- **b**: two.\n",
		"test/tools/apidump/surface/luks2.tsv":            "func\tClose\tvolume.go\n",
		"internal/cli/testdata/surface/luks2-cli.tsv":     "verb\topen\n",
		"pkg/luks2/testdata/tokens/systemd-recovery.json": "token\n",
		approvedBreaks:                                    `{"frozen": true, "breaks": ` + breaks + `, "released": []}`,
		surfaceDir + "/released.json": `{"release": "1.0.0", "listings": {
			"test/tools/apidump/surface/luks2.tsv": ["func\tClose", "func\tOpen"],
			"internal/cli/testdata/surface/luks2-cli.tsv": ["verb\topen"]},
			"goldens": ["` + strings.Repeat("0", 64) + `  pkg/luks2/testdata/tokens/gone.json"]}`,
	}
	for _, src := range sources {
		if !strings.HasSuffix(src, "_test.go") {
			files["test/tools/surfacecompat/"+filepath.Base(src)] = readFixture(t, tool, filepath.Base(src))
		}
	}
	writeFixture(t, work, files)
	gitIn(t, work, "add", ".")
	gitIn(t, work, "commit", "-q", "-m", "breaks")
	return work, agentGit
}

// approvedEntries approves the two breaks of assembleFixture for release 1.1.0.
const approvedEntries = `[
	{"surface": "test/tools/apidump/surface/luks2.tsv", "change": "removed: func Open", "release": "1.1.0",
	 "reason": "it leaked a key", "replacement": "OpenVolume", "approval": "#7"},
	{"surface": "pkg/luks2/testdata/tokens/gone.json", "change": "removed", "release": "1.1.0",
	 "reason": "it named the slot", "replacement": "the type systemd-recovery", "approval": "#8"}]`

// TestChangelogAssembleWritesTheApprovedBreaks: the section names each approved
// break, and the list and the record are those of the new release.
func TestChangelogAssembleWritesTheApprovedBreaks(t *testing.T) {
	const fragments = "### Fixed\n\n- **a**: one.\n\n### Added\n\n- **b**: two.\n\n"
	const before = "# Changelog\n\n"
	const after = "## [1.0.0] - 2026-01-01\n\n- entry\n\n"
	// section is the changelog's text between before and after, without the
	// heading, whose date is the day of the test.
	section := func(t *testing.T, work string) string {
		t.Helper()
		log := readFixture(t, work, "CHANGELOG.md")
		body, hasBefore := strings.CutPrefix(log, before+"## [1.1.0] - ")
		body, hasAfter := strings.CutSuffix(body, after)
		_, body, hasHeading := strings.Cut(body, "\n\n")
		if !hasBefore || !hasAfter || !hasHeading {
			t.Fatalf("no new section above the old one:\n%s", log)
		}
		return body
	}

	t.Run("approved breaks", func(t *testing.T) {
		work, agentGit := assembleFixture(t, approvedEntries)
		if out, ok := runTarget(t, work, agentGit, "changelog-assemble", "VERSION=v1.1.0"); !ok {
			t.Fatalf("make changelog-assemble failed:\n%s", out)
		}
		want := "### Changed — BREAKING: approved breaks of the public surfaces\n\n" +
			"- **public-surface-stability**: `test/tools/apidump/surface/luks2.tsv`: `removed: func Open`. " +
			"Reason: it leaked a key. Use instead: OpenVolume. Approval: #7.\n" +
			"- **public-surface-stability**: `pkg/luks2/testdata/tokens/gone.json`: `removed`. " +
			"Reason: it named the slot. Use instead: the type systemd-recovery. Approval: #8.\n\n" + fragments
		if got := section(t, work); got != want {
			t.Errorf("section:\n%s\nwant:\n%s", got, want)
		}
		var list struct {
			Breaks, Released []struct{ Approval string }
		}
		if err := json.Unmarshal([]byte(readFixture(t, work, approvedBreaks)), &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Breaks) != 0 || len(list.Released) != 2 || list.Released[0].Approval != "#7" || list.Released[1].Approval != "#8" {
			t.Errorf("the entries did not move: %+v", list)
		}
		if record := readFixture(t, work, surfaceDir+"/released.json"); !strings.Contains(record, `"release": "1.1.0"`) || strings.Contains(record, "Open") {
			t.Errorf("the record is not that of 1.1.0:\n%s", record)
		}
		// What it wrote is what the release target takes.
		gitIn(t, work, "add", ".")
		gitIn(t, work, "commit", "-q", "-m", "assemble")
		if out, ok := runRelease(t, work, agentGit, "v1.1.0"); !ok {
			t.Errorf("make release refused the assembled tree:\n%s", out)
		}
	})
	t.Run("no entry", func(t *testing.T) {
		work, agentGit := assembleFixture(t, "[]")
		writeFixture(t, work, map[string]string{approvedBreaks: `{"frozen": false, "breaks": [], "released": []}`})
		if out, ok := runTarget(t, work, agentGit, "changelog-assemble", "VERSION=v1.1.0"); !ok {
			t.Fatalf("make changelog-assemble failed:\n%s", out)
		}
		if got := section(t, work); got != fragments {
			t.Errorf("section:\n%s\nwant the fragments alone:\n%s", got, fragments)
		}
	})
	t.Run("break without an entry", func(t *testing.T) {
		work, agentGit := assembleFixture(t, "[]")
		out, ok := runTarget(t, work, agentGit, "changelog-assemble", "VERSION=v1.1.0")
		if ok || !strings.Contains(out, "removed: func Open") {
			t.Errorf("a break no entry names was assembled (ok=%v):\n%s", ok, out)
		}
		if got := gitIn(t, work, "status", "--porcelain"); got != "" {
			t.Errorf("the refusal wrote the tree: %q", got)
		}
	})
}

// TestReleaseRefusesAnEntryNotMoved: no target tags a release whose notes omit
// an approved break, or whose list cannot be read.
func TestReleaseRefusesAnEntryNotMoved(t *testing.T) {
	refused := func(t *testing.T, target, version, list string) {
		t.Helper()
		work, remote, agentGit := releaseFixture(t, "0.0.0", strings.TrimPrefix(version, "v"))
		if list == "" {
			gitIn(t, work, "rm", "-q", approvedBreaks)
		} else {
			writeFixture(t, work, map[string]string{approvedBreaks: list})
			gitIn(t, work, "add", ".")
		}
		gitIn(t, work, "commit", "-q", "-m", "list")
		out, ok := runTarget(t, work, agentGit, target, "VERSION="+version)
		if ok || !strings.Contains(out, "still holds approved breaks") || !strings.Contains(out, "make changelog-assemble VERSION="+version) {
			t.Errorf("make %s not refused (ok=%v):\n%s", target, ok, out)
		}
		if got := gitIn(t, work, "tag", "--list") + gitIn(t, remote, "tag", "--list"); got != "" {
			t.Errorf("a tag was cut on a refusal: %q", got)
		}
	}
	// A reason that quotes an empty list does not pass for one.
	entry := `{"frozen": true, "breaks": [{"reason": "\"breaks\": []"}], "released": []}`
	for _, tgt := range releaseTargets {
		t.Run(tgt.target, func(t *testing.T) { refused(t, tgt.target, tgt.version, entry) })
	}
	t.Run("no list", func(t *testing.T) { refused(t, "release", "v1.0.0", "") })
	t.Run("no breaks member", func(t *testing.T) { refused(t, "release", "v1.0.0", `{"frozen": true}`) })
}
