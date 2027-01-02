// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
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

// runIn runs script the way a GitHub step does (bash -eo pipefail), in dir,
// with only PATH, a private HOME and vars in its environment.
func runIn(t *testing.T, dir, script string, vars ...string) (int, string) {
	t.Helper()
	return runStepScriptIn(t, dir, append(gitEnv(t), vars...), script)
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
		"permissions:\n  contents: write\n  actions: write\n  id-token: write   # gitsign's keyless signing identity (step 5)\n\n",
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
	if s := runScript(t, step); strings.Contains(s, "--force") || strings.Contains(s, " -f ") || strings.Contains(s, "+refs/") {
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
	// `gh release view TAG` succeeds for a tag in $FAKE_GH_RELEASED, prints
	// $FAKE_GH_ERROR when set, and otherwise says what gh says of a tag with
	// no release.
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + rec + "'\n" +
		"if [ \"$1\" = release ] && [ \"$2\" = view ]; then\n" +
		"  case \" ${FAKE_GH_RELEASED:-} \" in *\" $3 \"*) exit 0 ;; esac\n" +
		"  if [ -n \"${FAKE_GH_ERROR:-}\" ]; then echo \"$FAKE_GH_ERROR\" >&2; exit 1; fi\n" +
		"  echo 'release not found' >&2; exit 1\n" +
		"fi\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o700); err != nil { // #nosec G306 -- an executable test stub
		t.Fatal(err)
	}
	return []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "GH_TOKEN=x", "GH_REPO=o/r"}, rec
}

// sshSigning stands in for gitsign: git configuration, by environment, that
// signs with a throwaway SSH key and verifies against the allowed-signers key
// (the signing key's own unless verifyWith names another). It needs
// ssh-keygen, as signatures_test.go does.
func sshSigning(t *testing.T, verifyWith string) []string {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("ssh-keygen is required to sign a test tag: %v", err)
	}
	dir := t.TempDir()
	newKey := func(name string) string {
		key := filepath.Join(dir, name)
		out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", key).CombinedOutput() // #nosec G204 -- ssh-keygen from PATH on a path this test made
		if err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
		return key
	}
	key := newKey("signer")
	allowed := key
	if verifyWith != "" {
		allowed = newKey(verifyWith)
	}
	pub, err := os.ReadFile(allowed + ".pub") // #nosec G304 -- a path this test made
	if err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signers, append([]byte("* "), pub...), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{
		"GIT_CONFIG_COUNT=3",
		"GIT_CONFIG_KEY_0=gpg.format", "GIT_CONFIG_VALUE_0=ssh",
		"GIT_CONFIG_KEY_1=user.signingkey", "GIT_CONFIG_VALUE_1=" + key,
		"GIT_CONFIG_KEY_2=gpg.ssh.allowedSignersFile", "GIT_CONFIG_VALUE_2=" + signers,
	}
}

// botTag tags rev as the tag job does: annotated, tagger github-actions[bot].
func botTag(t *testing.T, dir, name, rev string) {
	t.Helper()
	cmd := exec.Command("git", "tag", "-a", name, "-m", name, rev) // #nosec G204 -- git from PATH; arguments are test constants
	cmd.Dir = dir
	cmd.Env = append(gitEnv(t), "GIT_COMMITTER_NAME=github-actions[bot]",
		"GIT_COMMITTER_EMAIL=41898282+github-actions[bot]@users.noreply.github.com")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git tag %s: %v\n%s", name, err, out)
	}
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
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name string
		tags []string
		want string
	}{
		{"rc and alpha of one version", []string{"v0.2.1-alpha", "v1.0.3-alpha", "v1.0.3-rc.1"}, "v1.0.4-alpha"},
		{"final release", []string{"v1.0.3-rc.1", "v1.0.3"}, "v1.0.4-alpha"},
		{"numeric, not lexical", []string{"v1.0.9", "v1.0.10-alpha"}, "v1.0.11-alpha"},
		{"a lower tag pushed last", []string{"v2.1.0-alpha", "v1.9.9"}, "v2.1.1-alpha"},
		{"a candidate above the alphas", []string{"v1.0.9-alpha", "v1.1.0-rc.1"}, "v1.0.10-alpha"},
		{"several candidates above the alphas", []string{"v1.0.9-alpha", "v1.1.0-rc.9 v1.1.0-rc.10", "v1.2.0-rc.1"}, "v1.0.10-alpha"},
		{"a stable version after its candidate", []string{"v1.0.9-alpha", "v1.1.0-rc.1", "v1.1.0"}, "v1.1.1-alpha"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, origin, head := releaseRepo(t, tc.tags...)
			env, rec := fakeGH(t)
			env = append(env, sshSigning(t, "")...)
			if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc != 0 {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			if tag := git(t, origin, "cat-file", "-p", tc.want); !strings.Contains(tag, "-----BEGIN SSH SIGNATURE-----") {
				t.Errorf("%s is not signed:\n%s", tc.want, tag)
			}
			if tagger := git(t, origin, "for-each-ref", "--format=%(taggeremail)", "refs/tags/"+tc.want); tagger != "<41898282+github-actions[bot]@users.noreply.github.com>" {
				t.Errorf("%s's tagger is %s, want github-actions[bot]", tc.want, tagger)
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
	t.Run("only candidates", func(t *testing.T) {
		work, origin, head := releaseRepo(t, "v1.1.0-rc.1", "v1.1.0-rc.2")
		env, rec := fakeGH(t)
		env = append(env, sshSigning(t, "")...)
		rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...)
		if rc == 0 {
			t.Fatalf("want a failure: there is no tag to count from\n%s", out)
		}
		if want := "::error::every v* tag is a release candidate"; !strings.Contains(out, want) {
			t.Errorf("the job must say %q:\n%s", want, out)
		}
		if tags := git(t, origin, "tag", "--list"); tags != "v1.1.0-rc.1\nv1.1.0-rc.2" {
			t.Errorf("origin's tags changed: %q", tags)
		}
		if calls := ghCalls(t, rec); calls != "" {
			t.Errorf("gh was called: %q", calls)
		}
	})
}

func TestReleaseOnPushStopsOnATaggedCommit(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name, earlier, tag string
	}{
		{"a stable version", "v1.0.3-rc.1", "v1.0.3"},
		{"a candidate", "v1.0.9-alpha", "v1.1.0-rc.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, origin, head := releaseRepo(t, tc.earlier)
			git(t, work, "tag", "-a", tc.tag, "-m", "hand", head)
			git(t, work, "push", "-q", "origin", tc.tag)
			before := git(t, origin, "tag", "--list")
			env, rec := fakeGH(t)
			env = append(env, sshSigning(t, "")...)
			rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...)
			if rc != 0 {
				t.Fatalf("a commit a hand tag names must stop with success; rc %d\n%s", rc, out)
			}
			if want := "is already tagged (" + tc.tag; !strings.Contains(out, want) {
				t.Errorf("the job must say %q:\n%s", want, out)
			}
			if tags := git(t, origin, "tag", "--list"); tags != before {
				t.Errorf("origin's tags changed from %q to %q", before, tags)
			}
			if calls := ghCalls(t, rec); calls != "" {
				t.Errorf("gh was called: %q", calls)
			}
		})
	}
}

func TestReleaseOnPushNeverMovesATag(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	work, origin, head := releaseRepo(t, "v1.0.3-alpha")
	// The name the job derives is taken on origin, on another commit, and the
	// clone has not seen it.
	git(t, work, "tag", "-a", "v1.0.4-alpha", "-m", "taken", "HEAD~1")
	git(t, work, "push", "-q", "origin", "v1.0.4-alpha")
	taken := git(t, origin, "rev-parse", "v1.0.4-alpha^{commit}")
	git(t, work, "tag", "-d", "v1.0.4-alpha")
	env, rec := fakeGH(t)
	env = append(env, sshSigning(t, "")...)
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

// TestReleaseOnPushFollowsCommitOrder: a version is allocated only to a
// strict descendant of the highest tag's commit. An older commit whose CI
// finished late, or a head off the highest tag's line, stops with success and
// no tag; a run GitHub drops from the concurrency group is covered by the
// next green push, whose commit contains it.
func TestReleaseOnPushFollowsCommitOrder(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	t.Run("older than the highest tag", func(t *testing.T) {
		work, origin, _ := releaseRepo(t, "v1.0.3-alpha", "", "v1.0.4-alpha")
		older := git(t, work, "rev-parse", "HEAD~2")
		env, rec := fakeGH(t)
		env = append(env, sshSigning(t, "")...)
		rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+older)...)
		if rc != 0 {
			t.Fatalf("an older commit must stop with success; rc %d\n%s", rc, out)
		}
		if !strings.Contains(out, "is not a descendant of") {
			t.Errorf("the job must say why it stopped:\n%s", out)
		}
		if tags := git(t, origin, "tag", "--list"); tags != "v1.0.3-alpha\nv1.0.4-alpha" {
			t.Errorf("origin's tags changed: %q", tags)
		}
		if calls := ghCalls(t, rec); calls != "" {
			t.Errorf("gh was called: %q", calls)
		}
	})
	t.Run("off the highest tag's line", func(t *testing.T) {
		work, origin, head := releaseRepo(t, "v1.0.3-alpha")
		git(t, work, "checkout", "-q", "-b", "side", "HEAD~1")
		git(t, work, "commit", "-q", "--allow-empty", "-m", "side")
		git(t, work, "tag", "-a", "v1.0.5", "-m", "v1.0.5")
		git(t, work, "push", "-q", "origin", "v1.0.5")
		git(t, work, "checkout", "-q", "main")
		env, rec := fakeGH(t)
		env = append(env, sshSigning(t, "")...)
		if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc != 0 {
			t.Fatalf("a head off the highest tag's line must stop with success; rc %d\n%s", rc, out)
		}
		if tags := git(t, origin, "tag", "--list"); tags != "v1.0.3-alpha\nv1.0.5" {
			t.Errorf("origin's tags changed: %q", tags)
		}
		if calls := ghCalls(t, rec); calls != "" {
			t.Errorf("gh was called: %q", calls)
		}
	})
	t.Run("older than a candidate, newer than the last alpha", func(t *testing.T) {
		work, origin, _ := releaseRepo(t, "v1.0.9-alpha", "", "v1.1.0-rc.1")
		between := git(t, work, "rev-parse", "HEAD~2")
		env, rec := fakeGH(t)
		env = append(env, sshSigning(t, "")...)
		if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+between)...); rc != 0 {
			t.Fatalf("rc %d\n%s", rc, out)
		}
		if tags := git(t, origin, "tag", "--list", "*-alpha", "--points-at", between); tags != "v1.0.10-alpha" {
			t.Errorf("the commit below the candidate has alpha tags %q, want v1.0.10-alpha", tags)
		}
		if got, want := ghCalls(t, rec), "workflow run release.yml --ref v1.0.10-alpha"; got != want {
			t.Errorf("gh called with %q, want %q", got, want)
		}
	})
	t.Run("a dropped run is covered by the next", func(t *testing.T) {
		// v1.0.3-alpha on a; b's run was dropped; c's run tags c, which
		// contains b.
		work, origin, head := releaseRepo(t, "v1.0.3-alpha", "")
		dropped := git(t, work, "rev-parse", "HEAD~1")
		env, _ := fakeGH(t)
		env = append(env, sshSigning(t, "")...)
		if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc != 0 {
			t.Fatalf("rc %d\n%s", rc, out)
		}
		if got := git(t, origin, "rev-parse", "v1.0.4-alpha^{commit}"); got != head {
			t.Fatalf("v1.0.4-alpha names %s, want %s", got, head)
		}
		git(t, origin, "merge-base", "--is-ancestor", dropped, "v1.0.4-alpha")
	})
}

// TestReleaseOnPushRedispatchesAnUnreleasedAlpha: a per-push alpha tag with no
// GitHub release (its dispatch failed) is dispatched again, never re-tagged;
// a released one, or an alpha someone else tagged, is left alone.
func TestReleaseOnPushRedispatchesAnUnreleasedAlpha(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name   string
		bot    bool
		vars   []string
		wantRC bool
		wantGH string
	}{
		{"no release: dispatched again", true, nil, true,
			"release view v1.0.4-alpha --json tagName\nworkflow run release.yml --ref v1.0.4-alpha"},
		{"released: nothing to do", true, []string{"FAKE_GH_RELEASED=v1.0.4-alpha"}, true,
			"release view v1.0.4-alpha --json tagName"},
		{"a hand-cut alpha: not ours", false, nil, true, ""},
		{"gh fails otherwise: the job fails", true, []string{"FAKE_GH_ERROR=HTTP 502"}, false,
			"release view v1.0.4-alpha --json tagName"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, origin, head := releaseRepo(t, "v1.0.3-alpha")
			if tc.bot {
				botTag(t, work, "v1.0.4-alpha", head)
			} else {
				git(t, work, "tag", "-a", "v1.0.4-alpha", "-m", "hand", head)
			}
			git(t, work, "push", "-q", "origin", "--tags")
			before := git(t, origin, "rev-parse", "v1.0.4-alpha")
			env, rec := fakeGH(t)
			env = append(env, sshSigning(t, "")...)
			rc, out := runIn(t, work, script, append(append(env, tc.vars...), "HEAD_SHA="+head)...)
			if (rc == 0) != tc.wantRC {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			if got := git(t, origin, "rev-parse", "v1.0.4-alpha"); got != before {
				t.Errorf("v1.0.4-alpha was re-made: %s, was %s", got, before)
			}
			if got := ghCalls(t, rec); got != tc.wantGH {
				t.Errorf("gh called with %q, want %q", got, tc.wantGH)
			}
		})
	}
}

// TestReleaseOnPushSignsOrPushesNothing: the tag is signed and its signature
// verified before the push; a signing or verification failure fails the job
// with no tag on origin and no dispatch.
func TestReleaseOnPushSignsOrPushesNothing(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name string
		vars func(t *testing.T) []string
	}{
		{"signing fails", func(t *testing.T) []string {
			return []string{"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=gpg.format", "GIT_CONFIG_VALUE_0=ssh",
				"GIT_CONFIG_KEY_1=user.signingkey", "GIT_CONFIG_VALUE_1=" + filepath.Join(t.TempDir(), "absent")}
		}},
		{"the signature does not verify", func(t *testing.T) []string { return sshSigning(t, "someone-else") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, origin, head := releaseRepo(t, "v1.0.3-alpha")
			env, rec := fakeGH(t)
			env = append(env, tc.vars(t)...)
			if rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...); rc == 0 {
				t.Fatalf("an unsigned or unverified tag must fail the job\n%s", out)
			}
			if tags := git(t, origin, "tag", "--list"); tags != "v1.0.3-alpha" {
				t.Errorf("origin's tags changed: %q", tags)
			}
			if calls := ghCalls(t, rec); calls != "" {
				t.Errorf("gh was called: %q", calls)
			}
		})
	}
}

// flakyVerify puts a git and a sleep on PATH in front of env's: the git fails
// `git verify-tag` its first fails calls as gitsign does when the Rekor log
// has no entry yet, records every `git tag -s`, `git verify-tag` and `git push`, and
// hands everything else to the real git; the sleep records its argument and
// returns at once. It returns env with PATH replaced and the record's path.
func flakyVerify(t *testing.T, env []string, fails int) ([]string, string) {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	rec, count := filepath.Join(bin, "calls"), filepath.Join(bin, "verify.count")
	gitStub := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"tag) [ \"$2\" = -s ] && echo sign >> '" + rec + "' ;;\n" +
		"push) echo push >> '" + rec + "' ;;\n" +
		"verify-tag)\n" +
		"  echo verify >> '" + rec + "'\n" +
		"  n=$(cat '" + count + "' 2>/dev/null || echo 0); n=$((n + 1)); echo $n > '" + count + "'\n" +
		"  if [ $n -le " + strconv.Itoa(fails) + " ]; then\n" +
		"    echo 'error: no signer could be verified online: signer 0: looking up rekor entry: could not find matching tlog entry' >&2; exit 1\n" +
		"  fi ;;\n" +
		"esac\n" +
		"exec '" + realGit + "' \"$@\"\n"
	sleepStub := "#!/bin/sh\necho \"sleep $1\" >> '" + rec + "'\n"
	for name, body := range map[string]string{"git": gitStub, "sleep": sleepStub} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil { // #nosec G306 -- an executable test stub
			t.Fatal(err)
		}
	}
	out := make([]string, 0, len(env))
	for _, v := range env {
		if p, ok := strings.CutPrefix(v, "PATH="); ok {
			v = "PATH=" + bin + string(os.PathListSeparator) + p
		}
		out = append(out, v)
	}
	return out, rec
}

// TestReleaseOnPushRetriesTheTagCheck: gitsign's check of a fresh signature
// can fail until the Rekor log returns its entry. The step's own script
// retries `git verify-tag` with growing waits, never signing again: a check
// that passes on the first or a later attempt pushes once and dispatches
// once; one that never passes deletes the local tag, pushes nothing and
// fails the job.
func TestReleaseOnPushRetriesTheTagCheck(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
	for _, tc := range []struct {
		name  string
		fails int
		ok    bool
		calls string
	}{
		{"first attempt", 0, true, "sign\nverify\npush"},
		{"a later attempt", 2, true, "sign\nverify\nsleep 5\nverify\nsleep 10\nverify\npush"},
		{"never", 99, false, "sign\nverify\nsleep 5\nverify\nsleep 10\nverify\nsleep 20\nverify\nsleep 30\nverify\nsleep 55\nverify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, origin, head := releaseRepo(t, "v1.0.3-alpha")
			env, gh := fakeGH(t)
			env, rec := flakyVerify(t, append(env, sshSigning(t, "")...), tc.fails)
			rc, out := runIn(t, work, script, append(env, "HEAD_SHA="+head)...)
			if (rc == 0) != tc.ok {
				t.Fatalf("rc %d\n%s", rc, out)
			}
			if got := ghCalls(t, rec); got != tc.calls {
				t.Errorf("sign, verify and sleep calls\n%s\nwant\n%s", got, tc.calls)
			}
			if !tc.ok {
				if tags := git(t, origin, "tag", "--list"); tags != "v1.0.3-alpha" {
					t.Errorf("origin's tags changed: %q", tags)
				}
				if tags := git(t, work, "tag", "--list", "v1.0.4-alpha"); tags != "" {
					t.Errorf("the unverified tag was kept: %q", tags)
				}
				if calls := ghCalls(t, gh); calls != "" {
					t.Errorf("gh was called: %q", calls)
				}
				if !strings.Contains(out, "attempt 5 of 6 failed") || !strings.Contains(out, "does not verify after 6 attempts; nothing pushed") {
					t.Errorf("the job must say which attempt failed and that nothing was pushed:\n%s", out)
				}
				return
			}
			if got := git(t, origin, "rev-parse", "v1.0.4-alpha^{commit}"); got != head {
				t.Errorf("origin's v1.0.4-alpha names %s, want the head %s", got, head)
			}
			if got, want := ghCalls(t, gh), "workflow run release.yml --ref v1.0.4-alpha"; got != want {
				t.Errorf("gh called with %q, want %q", got, want)
			}
			if tc.fails > 0 && !strings.Contains(out, "attempt "+strconv.Itoa(tc.fails)+" of 6 failed") {
				t.Errorf("the job must say which attempt failed:\n%s", out)
			}
		})
	}
}

// TestReleaseOnPushInstallsPinnedGitsign: the signer is a pinned gitsign
// release checked against its SHA-256 before it runs, configured as git's
// x509 program; the tag step signs (-s) and verifies before it pushes.
func TestReleaseOnPushInstallsPinnedGitsign(t *testing.T) {
	j := job(t, releaseOnPush(t), "tag")
	install := stepBlock(t, j, "Install gitsign")
	for _, re := range []string{
		`GITSIGN_VERSION: [0-9]+\.[0-9]+\.[0-9]+\n`,
		`GITSIGN_SHA256: [0-9a-f]{64}\n`,
		`releases/download/v\$\{GITSIGN_VERSION\}/gitsign_\$\{GITSIGN_VERSION\}_linux_amd64`,
		`(?s)sha256sum --check --strict -\n.*chmod 0755 .*GITHUB_PATH`,
		`git config --global gpg\.format x509\n`,
		`git config --global gpg\.x509\.program gitsign\n`,
	} {
		if !regexp.MustCompile(re).MatchString(install) {
			t.Errorf("the gitsign install step lacks %s", re)
		}
	}
	if strings.Contains(install, "latest") {
		t.Error("gitsign must be a pinned release, never latest")
	}
	if strings.Index(j, "- name: Install gitsign") > strings.Index(j, "- name: "+releaseOnPushStep) {
		t.Error("gitsign must be installed before the tag step")
	}
	s := runScript(t, stepBlock(t, j, releaseOnPushStep))
	sign, verify, push := strings.Index(s, "git tag -s "), strings.Index(s, "git verify-tag "), strings.Index(s, "git push origin")
	if sign < 0 || verify < sign || push < verify {
		t.Error("the tag step must sign the tag, then verify it, then push it")
	}
	if strings.Contains(s, "tag -a ") {
		t.Error("the tag step must not make an unsigned tag")
	}
}

func TestReleaseOnPushRefusesBadInput(t *testing.T) {
	script := runScript(t, stepBlock(t, job(t, releaseOnPush(t), "tag"), releaseOnPushStep))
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
	script := runScript(t, stepBlock(t, job(t, readFile(t, ".github/workflows/release.yml"), "verify"), "Verify VERSION matches the tag"))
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
		{"workflow_dispatch", "v1.0.3-alpha", "1.0.3", false},
		{"workflow_dispatch", "v1.0.10-alpha", "1.1.0", false},
		{"workflow_dispatch", "v1.0.9-alpha", "1.0.10", false},
		{"workflow_dispatch", "v1.0.04-alpha", "1.0.3", false},
		{"workflow_dispatch", "v1.0.4-alpha", "1.0.3-beta", false},
		// A candidate in VERSION is no floor for a dispatched alpha.
		{"workflow_dispatch", "v1.0.10-alpha", "1.1.0-rc.1", true},
		{"workflow_dispatch", "v1.0.3-alpha", "1.0.3-rc.1", true},
		{"workflow_dispatch", "v1.0.2-alpha", "1.0.3-rc.1", true},
		{"workflow_dispatch", "v1.0.10-alpha", "1.1.0-rc.0", false},
		{"push", "v1.0.10-alpha", "1.1.0-rc.1", false},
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
	script := runScript(t, stepBlock(t, job(t, readFile(t, ".github/workflows/release.yml"), "publish"), "Extract changelog section"))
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

func TestReleasePrereleaseFollowsTheTag(t *testing.T) {
	checkReleaseInput(t, "prerelease", []releaseInputCase{
		{"push", "v1.1.0-rc.1", true},
		{"push", "v1.0.4-alpha", true},
		{"workflow_dispatch", "v1.0.4-alpha", true},
		{"push", "v1.1.0", false},
		{"workflow_dispatch", "v1.1.0", false},
	})
}

// A candidate's release stays a draft until the candidate is checked; every
// other release is published at once.
func TestReleaseCandidateIsADraft(t *testing.T) {
	checkReleaseInput(t, "draft", []releaseInputCase{
		{"push", "v1.1.0-rc.1", true},
		{"push", "v1.0.4-alpha", false},
		{"workflow_dispatch", "v1.0.4-alpha", false},
		{"push", "v1.1.0", false},
	})
}

type releaseInputCase struct {
	event, tag string
	want       bool
}

// checkReleaseInput evaluates the named input of the release step for each
// case's event and tag.
func checkReleaseInput(t *testing.T, input string, cases []releaseInputCase) {
	t.Helper()
	step := stepBlock(t, job(t, readFile(t, ".github/workflows/release.yml"), "publish"), "Create Release (github.com)")
	m := regexp.MustCompile(`\n\s*` + input + `: \$\{\{ (.*) \}\}\n`).FindStringSubmatch(step)
	if m == nil {
		t.Fatalf("the release step has no %s expression", input)
	}
	for _, tc := range cases {
		got, err := evalPrerelease(m[1], map[string]string{
			"github.event_name":        tc.event,
			"needs.verify.outputs.tag": tc.tag,
		})
		if err != nil {
			t.Fatalf("%s: ${{ %s }}: %v", input, m[1], err)
		}
		if got != tc.want {
			t.Errorf("%s for a %s of %s is %v, want %v", input, tc.event, tc.tag, got, tc.want)
		}
	}
}

// evalPrerelease evaluates the small expression language the prerelease
// and draft inputs use: terms joined by &&, each `ctx == 'lit'`,
// `endsWith(ctx, 'lit')` or `contains(ctx, 'lit')`. As on the forge, contains
// ignores case. Anything else is an error, so the test fails rather than
// guess.
func evalPrerelease(expr string, ctx map[string]string) (bool, error) {
	eq := regexp.MustCompile(`^([a-z_.]+) == '([^']*)'$`)
	ends := regexp.MustCompile(`^endsWith\(([a-z_.]+), '([^']*)'\)$`)
	has := regexp.MustCompile(`^contains\(([a-z_.]+), '([^']*)'\)$`)
	lookup := func(name string) (string, error) {
		v, ok := ctx[name]
		if !ok {
			return "", errors.New("unknown context " + name)
		}
		return v, nil
	}
	result := true
	for _, term := range strings.Split(expr, " && ") {
		term = strings.TrimSpace(term)
		if m := eq.FindStringSubmatch(term); m != nil {
			v, err := lookup(m[1])
			if err != nil {
				return false, err
			}
			result = result && v == m[2]
		} else if m := ends.FindStringSubmatch(term); m != nil {
			v, err := lookup(m[1])
			if err != nil {
				return false, err
			}
			result = result && strings.HasSuffix(v, m[2])
		} else if m := has.FindStringSubmatch(term); m != nil {
			v, err := lookup(m[1])
			if err != nil {
				return false, err
			}
			result = result && strings.Contains(strings.ToLower(v), strings.ToLower(m[2]))
		} else {
			return false, errors.New("unsupported term " + term)
		}
	}
	return result, nil
}
