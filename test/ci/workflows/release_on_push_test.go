// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	releaseOnPushWorkflow = ".github/workflows/release-on-push.yml"
	releaseOnPushStep     = "Tag the next alpha and dispatch the release"
)

// releaseOnPush is release-on-push.yml, or a skip in a tree that strips it
// at publish (readUnlessStripped: a tree that must carry it still fails).
func releaseOnPush(t *testing.T) string {
	t.Helper()
	wf, ok := readUnlessStripped(t, releaseOnPushWorkflow)
	if !ok {
		t.Skipf("%s is stripped at publish", releaseOnPushWorkflow)
	}
	return wf
}

// runBlock returns the `run: |` script of one step block, de-indented. It
// fails the test when the step has no run block or the script still holds a
// `${{ … }}` expression: every value a script reads must come through env:.
func runBlock(t *testing.T, step string) string {
	t.Helper()
	lines := strings.Split(step, "\n")
	start, indent := -1, 0
	for i, l := range lines {
		if strings.TrimSpace(l) == "run: |" {
			start, indent = i+1, len(l)-len(strings.TrimLeft(l, " "))
			break
		}
	}
	if start < 0 {
		t.Fatal("the step has no `run: |` block")
	}
	var body []string
	strip := -1
	for _, l := range lines[start:] {
		if strings.TrimSpace(l) == "" {
			body = append(body, "")
			continue
		}
		in := len(l) - len(strings.TrimLeft(l, " "))
		if in <= indent {
			break
		}
		if strip < 0 {
			strip = in
		}
		body = append(body, l[strip:])
	}
	script := strings.Join(body, "\n") + "\n"
	if strings.Contains(script, "${{") {
		t.Fatalf("the run block splices an expression into the script:\n%s", script)
	}
	return script
}

// runIn runs script the way a GitHub step does (bash -eo pipefail), in dir,
// with only PATH, a private HOME and vars in its environment.
func runIn(t *testing.T, dir, script string, vars ...string) (int, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is required to run a step script: %v", err)
	}
	path := filepath.Join(t.TempDir(), "step.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "--noprofile", "--norc", "-eo", "pipefail", path) // #nosec G204 -- bash from PATH on a script this test wrote
	cmd.Dir = dir
	cmd.Env = append(gitEnv(t), vars...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, out.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), out.String()
	default:
		t.Fatalf("running a step script: %v", err)
		return -1, ""
	}
}

// gitEnv isolates git from the host's configuration (no signing, no hooks).
func gitEnv(t *testing.T) []string {
	t.Helper()
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...) // #nosec G204 -- git from PATH; arguments are test constants
	cmd.Dir = dir
	cmd.Env = gitEnv(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestReleaseOnPushTrigger(t *testing.T) {
	wf := releaseOnPush(t)
	for _, want := range []string{
		"on:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n    branches: [main]\n\n",
		"concurrency:\n  group: release-on-push\n  cancel-in-progress: false\n",
		"permissions:\n  contents: write\n  actions: write\n\n",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("release-on-push.yml lacks\n%s", want)
		}
	}
	j := job(t, wf, "tag")
	if !strings.Contains(j, "    if: github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'push'\n") {
		t.Error("the tag job must run only for a successful CI run of a push")
	}
	checkout := j[strings.Index(j, "actions/checkout@"):]
	for _, want := range []string{"ref: ${{ github.event.workflow_run.head_sha }}", "fetch-depth: 0", "fetch-tags: true"} {
		if !strings.Contains(checkout[:strings.Index(checkout, "- name:")], want) {
			t.Errorf("the checkout lacks %q", want)
		}
	}
	step := stepBlock(t, j, releaseOnPushStep)
	for _, want := range []string{"GH_TOKEN: ${{ github.token }}", "HEAD_SHA: ${{ github.event.workflow_run.head_sha }}"} {
		if !strings.Contains(step, want) {
			t.Errorf("the tag step lacks %q", want)
		}
	}
	if s := runBlock(t, step); strings.Contains(s, "--force") || strings.Contains(s, " -f ") || strings.Contains(s, "+refs/") {
		t.Error("the tag step must never move or force a tag")
	}
}

// releaseRepo makes an origin and a clone of it: one commit per entry of
// tags (each tagged with its space-separated names, annotated) and an
// untagged head commit on top. It returns the clone, the origin and head.
func releaseRepo(t *testing.T, tags ...string) (work, origin, head string) {
	t.Helper()
	root := t.TempDir()
	origin, work = filepath.Join(root, "origin.git"), filepath.Join(root, "work")
	git(t, root, "init", "-q", "--bare", origin)
	git(t, root, "init", "-q", "-b", "main", work)
	git(t, work, "remote", "add", "origin", origin)
	for i, names := range append(tags, "") {
		git(t, work, "commit", "-q", "--allow-empty", "-m", "c"+string(rune('a'+i)))
		for _, n := range strings.Fields(names) {
			git(t, work, "tag", "-a", n, "-m", n)
		}
	}
	git(t, work, "push", "-q", "origin", "main", "--tags")
	return work, origin, git(t, work, "rev-parse", "HEAD")
}

// fakeGH puts a gh on PATH that records its arguments; it returns the extra
// environment and the record's path.
func fakeGH(t *testing.T) ([]string, string) {
	t.Helper()
	bin := t.TempDir()
	rec := filepath.Join(bin, "gh.args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + rec + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o700); err != nil { // #nosec G306 -- an executable test stub
		t.Fatal(err)
	}
	return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "GH_TOKEN=x", "GH_REPO=o/r"}, rec
}

func ghCalls(t *testing.T, rec string) string {
	t.Helper()
	b, err := os.ReadFile(rec) // #nosec G304 -- a path this test made
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestReleaseOnPushBumpsTagsAndDispatches(t *testing.T) {
	script := runBlock(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name string
		tags []string
		want string
	}{
		{"rc and alpha of one version", []string{"v0.2.1-alpha", "v1.0.3-alpha", "v1.0.3-rc.1"}, "v1.0.4-alpha"},
		{"final release", []string{"v1.0.3-rc.1", "v1.0.3"}, "v1.0.4-alpha"},
		{"numeric, not lexical", []string{"v1.0.9", "v1.0.10-alpha"}, "v1.0.11-alpha"},
		{"a lower tag pushed last", []string{"v2.1.0-alpha", "v1.9.9"}, "v2.1.1-alpha"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, origin, head := releaseRepo(t, tc.tags...)
			env, rec := fakeGH(t)
			if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc != 0 {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			if got := git(t, origin, "rev-parse", tc.want+"^{commit}"); got != head {
				t.Errorf("origin's %s names %s, want the head %s", tc.want, got, head)
			}
			if kind := git(t, origin, "cat-file", "-t", tc.want); kind != "tag" {
				t.Errorf("%s is a %s, want an annotated tag", tc.want, kind)
			}
			if got, want := ghCalls(t, rec), "workflow run release.yml --ref "+tc.want; got != want {
				t.Errorf("gh called with %q, want %q", got, want)
			}
		})
	}
}

func TestReleaseOnPushStopsOnATaggedCommit(t *testing.T) {
	script := runBlock(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	work, origin, head := releaseRepo(t, "v1.0.3-rc.1")
	git(t, work, "tag", "-a", "v1.0.3", "-m", "hand", head)
	git(t, work, "push", "-q", "origin", "v1.0.3")
	env, rec := fakeGH(t)
	if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc != 0 {
		t.Fatalf("a commit a hand tag names must stop with success; rc %d\n%s", rc, out)
	}
	if tags := git(t, origin, "tag", "--list"); tags != "v1.0.3\nv1.0.3-rc.1" {
		t.Errorf("origin's tags changed: %q", tags)
	}
	if calls := ghCalls(t, rec); calls != "" {
		t.Errorf("gh was called: %q", calls)
	}
}

func TestReleaseOnPushNeverMovesATag(t *testing.T) {
	script := runBlock(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	work, origin, head := releaseRepo(t, "v1.0.3-alpha")
	// The name the job derives is taken on origin, on another commit, and the
	// clone has not seen it.
	git(t, work, "tag", "-a", "v1.0.4-alpha", "-m", "taken", "HEAD~1")
	git(t, work, "push", "-q", "origin", "v1.0.4-alpha")
	taken := git(t, origin, "rev-parse", "v1.0.4-alpha^{commit}")
	git(t, work, "tag", "-d", "v1.0.4-alpha")
	env, rec := fakeGH(t)
	if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc == 0 {
		t.Fatalf("pushing over an existing tag must fail the job\n%s", out)
	}
	if got := git(t, origin, "rev-parse", "v1.0.4-alpha^{commit}"); got != taken {
		t.Errorf("origin's v1.0.4-alpha moved from %s to %s", taken, got)
	}
	if calls := ghCalls(t, rec); calls != "" {
		t.Errorf("gh was called after a failed push: %q", calls)
	}
}

func TestReleaseOnPushRefusesBadInput(t *testing.T) {
	script := runBlock(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name string
		tags []string
		sha  func(head string) string
	}{
		{"no tag to count from", nil, func(h string) string { return h }},
		{"head is not a sha", []string{"v1.0.3"}, func(string) string { return "main" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, _, head := releaseRepo(t, tc.tags...)
			env, rec := fakeGH(t)
			if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+tc.sha(head))...); rc == 0 {
				t.Fatalf("want a failure\n%s", out)
			}
			if calls := ghCalls(t, rec); calls != "" {
				t.Errorf("gh was called: %q", calls)
			}
		})
	}
}

func TestReleaseIsDispatchable(t *testing.T) {
	wf := readFile(t, ".github/workflows/release.yml")
	if !strings.Contains(wf, "on:\n  push:\n    tags:\n      - \"v*\"\n") {
		t.Error("release.yml must still run on a pushed v* tag")
	}
	if !strings.Contains(wf, "\n  workflow_dispatch:\n") {
		t.Error("release.yml must take workflow_dispatch: release-on-push.yml dispatches it")
	}
}

func TestReleaseVerifyTagAgainstVersion(t *testing.T) {
	script := runBlock(t, stepBlock(t, job(t, readFile(t, ".github/workflows/release.yml"), "verify"), "Verify VERSION matches the tag"))
	for _, tc := range []struct {
		event, tag, version string
		ok                  bool
	}{
		// A pushed tag: equal to VERSION, exactly as before.
		{"push", "v1.0.3-rc.1", "1.0.3-rc.1", true},
		{"push", "v1.0.4-alpha", "1.0.3-rc.1", false},
		{"push", "v1.0.3-alpha", "1.0.3-alpha", true},
		// A dispatched per-push alpha: not below VERSION.
		{"workflow_dispatch", "v1.0.4-alpha", "1.0.3-rc.1", true},
		{"workflow_dispatch", "v1.0.4-alpha", "1.0.3", true},
		{"workflow_dispatch", "v1.0.3-alpha", "1.0.3-alpha", true},
		{"workflow_dispatch", "v2.0.0-alpha", "1.10.0", true},
		{"workflow_dispatch", "v1.0.10-alpha", "1.0.9", true},
		{"workflow_dispatch", "v1.0.3-alpha", "1.0.3-rc.1", false},
		{"workflow_dispatch", "v1.0.3-alpha", "1.0.3", false},
		{"workflow_dispatch", "v1.0.2-alpha", "1.0.3-rc.1", false},
		{"workflow_dispatch", "v1.0.9-alpha", "1.0.10", false},
		{"workflow_dispatch", "v1.0.04-alpha", "1.0.3", false},
		{"workflow_dispatch", "v1.0.4-alpha", "1.0.3-beta", false},
		// A dispatched tag that is not an alpha: equal to VERSION.
		{"workflow_dispatch", "v1.0.4-rc.1", "1.0.3", false},
		{"workflow_dispatch", "v1.0.3", "1.0.3", true},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(tc.version+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rc, out := runIn(t, dir, script, "TAG="+tc.tag, "EVENT="+tc.event)
		if (rc == 0) != tc.ok {
			t.Errorf("%s of %s with VERSION %s: rc %d, want ok=%v\n%s", tc.event, tc.tag, tc.version, rc, tc.ok, out)
		}
	}
}

func TestReleaseNotesForADispatchedAlpha(t *testing.T) {
	script := runBlock(t, stepBlock(t, job(t, readFile(t, ".github/workflows/release.yml"), "publish"), "Extract changelog section"))
	for _, tc := range []struct {
		event, tag, changelog, want string
		ok                          bool
	}{
		{"push", "v1.0.3", "# Changelog\n\n## [1.0.3] - 2026-01-01\n\nfixed\n\n## [1.0.2]\n", "fixed", true},
		{"push", "v1.0.4-alpha", "# Changelog\n\n## [1.0.3]\n\nfixed\n", "", false},
		{"workflow_dispatch", "v1.0.4-alpha", "# Changelog\n\n## [1.0.3]\n\nfixed\n", "Pre-release v1.0.4-alpha, published from main at abc", true},
		{"workflow_dispatch", "v1.0.4", "# Changelog\n\n## [1.0.3]\n\nfixed\n", "", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte(tc.changelog), 0o600); err != nil {
			t.Fatal(err)
		}
		outFile := filepath.Join(dir, "out")
		rc, out := runIn(t, dir, script, "TAG="+tc.tag, "SHA=abc", "EVENT="+tc.event, "GITHUB_OUTPUT="+outFile)
		if (rc == 0) != tc.ok {
			t.Errorf("%s of %s: rc %d, want ok=%v\n%s", tc.event, tc.tag, rc, tc.ok, out)
			continue
		}
		if tc.ok {
			b, err := os.ReadFile(outFile) // #nosec G304 -- a path this test made
			if err != nil || !strings.Contains(string(b), tc.want) {
				t.Errorf("%s of %s: notes %q lack %q (%v)", tc.event, tc.tag, b, tc.want, err)
			}
		}
	}
}

func TestReleasePrereleaseOnlyWhenDispatched(t *testing.T) {
	step := stepBlock(t, job(t, readFile(t, ".github/workflows/release.yml"), "publish"), "Create Release (github.com)")
	if !strings.Contains(step, "prerelease: ${{ github.event_name == 'workflow_dispatch' }}") {
		t.Error("a dispatched per-push alpha must publish as a pre-release, and a pushed tag as before")
	}
}
