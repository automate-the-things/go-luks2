package workflows

import (
	"strings"
	"testing"
)

// The runner's apt cache reaches the image builds as the BuildKit secret
// aptproxy, never a build arg: a build arg a RUN uses is recorded in the image
// history, which make ci-image-history refuses for any private address (#560).
const (
	aptProxyMount = "--mount=type=secret,id=aptproxy,required=false"
	aptProxyRead  = "/run/secrets/aptproxy"
	aptProxyFile  = "/etc/apt/apt.conf.d/99aptproxy"
	aptProxyRm    = "rm -f " + aptProxyFile
)

// logicalLines joins backslash-continued lines and drops comment lines, so one
// Dockerfile instruction or one Makefile recipe command is one string.
func logicalLines(text string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") && cur.Len() == 0 {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			cur.WriteString(strings.TrimSuffix(trimmed, "\\"))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		out = append(out, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// aptRunProblems returns, for each RUN instruction that calls apt-get, what it
// lacks: the aptproxy secret mount, writing the proxy file from that secret,
// and removing the file after the last apt-get in the same RUN.
func aptRunProblems(dockerfile string) (runs int, problems []string) {
	for _, ins := range logicalLines(dockerfile) {
		if !strings.HasPrefix(ins, "RUN ") || !strings.Contains(ins, "apt-get") {
			continue
		}
		runs++
		short := ins
		if len(short) > 100 {
			short = short[:100]
		}
		if !strings.Contains(ins, aptProxyMount) {
			problems = append(problems, "no "+aptProxyMount+": "+short)
		}
		if !strings.Contains(ins, aptProxyRead) || !strings.Contains(ins, "> "+aptProxyFile) {
			problems = append(problems, "does not write "+aptProxyFile+" from the secret: "+short)
		}
		rm := strings.LastIndex(ins, aptProxyRm)
		if rm < 0 || rm < strings.LastIndex(ins, "apt-get") {
			problems = append(problems, "does not remove "+aptProxyFile+" after its last apt-get: "+short)
		}
	}
	return runs, problems
}

func TestDockerfileAptRunsUseTheAptProxySecret(t *testing.T) {
	for file, want := range map[string]int{
		"build/docker/cli/Dockerfile":          1,
		"build/docker/devcontainer/Dockerfile": 4,
	} {
		text := readFile(t, file)
		runs, problems := aptRunProblems(text)
		if runs < want {
			t.Errorf("%s: %d RUN instructions call apt-get, want at least %d (did the parser stop seeing them?)", file, runs, want)
		}
		for _, p := range problems {
			t.Errorf("%s: %s", file, p)
		}
		for _, line := range logicalLines(text) {
			if strings.HasPrefix(line, "ARG APT_PROXY") || strings.HasPrefix(line, "ENV APT_PROXY") {
				t.Errorf("%s: the apt proxy is a build arg or env (%q); it must be the aptproxy secret", file, line)
			}
		}
	}
}

func TestAptRunProblemsCatchesARemovedMountOrCleanup(t *testing.T) {
	good := "FROM x\nRUN " + aptProxyMount + " \\\n    set -eu; \\\n" +
		"    if [ -s " + aptProxyRead + " ]; then printf '%s' \"$(cat " + aptProxyRead + ")\" > " + aptProxyFile + "; fi; \\\n" +
		"    apt-get update; \\\n    " + aptProxyRm + "\n"
	if runs, problems := aptRunProblems(good); runs != 1 || len(problems) != 0 {
		t.Fatalf("good RUN: runs=%d problems=%v", runs, problems)
	}
	for name, bad := range map[string]string{
		"no mount":            strings.Replace(good, aptProxyMount, "", 1),
		"no cleanup":          strings.Replace(good, aptProxyRm, "true", 1),
		"cleanup before apt":  strings.Replace(strings.Replace(good, "    "+aptProxyRm+"\n", "    true\n", 1), "    apt-get update;", "    "+aptProxyRm+"; apt-get update;", 1),
		"proxy never written": strings.Replace(good, "> "+aptProxyFile, "> /dev/null", 1),
	} {
		if _, problems := aptRunProblems(bad); len(problems) == 0 {
			t.Errorf("%s: no problem reported for\n%s", name, bad)
		}
	}
}

func TestMakefileImageBuildsPassTheAptProxySecret(t *testing.T) {
	text := readFile(t, "Makefile")
	lines := logicalLines(text)
	builds := 0
	for _, line := range lines {
		if !strings.Contains(line, "-f build/docker/cli/Dockerfile") && !strings.Contains(line, "-f $(DEVCONTAINER_DOCKERFILE)") {
			continue
		}
		builds++
		if !strings.Contains(line, "$(APT_PROXY_SECRET)") {
			short := line
			if len(short) > 160 {
				short = short[:160]
			}
			t.Errorf("a docker build of an apt-using Dockerfile lacks $(APT_PROXY_SECRET): %s", short)
		}
	}
	// The CLI image, the devcontainer, the integration image and the toolchain image.
	if builds < 4 {
		t.Errorf("found %d docker builds of the two Dockerfiles, want at least 4", builds)
	}
	for _, want := range []string{
		"APT_PROXY ?= $(DEVCACHE_APT_PROXY)",
		"export APT_PROXY",
		"APT_PROXY_SECRET = $(if $(APT_PROXY),--secret id=aptproxy$(comma)env=APT_PROXY)",
	} {
		found := false
		for _, line := range lines {
			if line == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Makefile lacks the line %q", want)
		}
	}
	cic := false
	for _, line := range lines {
		if strings.Contains(line, "export CIC_BUILD_ARGS") {
			cic = true
			if !strings.Contains(line, `$(if $(APT_PROXY),APT_PROXY="$(APT_PROXY)")`) {
				t.Errorf("CIC_BUILD_ARGS does not hand APT_PROXY to the toolchain build: %s", line)
			}
		}
	}
	if !cic {
		t.Error("Makefile has no CIC_BUILD_ARGS export")
	}
	if strings.Contains(text, "--build-arg APT_PROXY") {
		t.Error("the apt proxy is passed as a build arg; it must be the aptproxy secret")
	}
}
