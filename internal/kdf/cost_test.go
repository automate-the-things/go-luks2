// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package kdf

import "testing"

func TestValidateCostPBKDF2(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    Params
		ok   bool
	}{
		{"within range", Params{Type: "pbkdf2", Iterations: intPtr(1000)}, true},
		{"at the minimum", Params{Type: "pbkdf2", Iterations: intPtr(MinKDFIterations)}, true},
		{"at the ceiling", Params{Type: "pbkdf2", Iterations: intPtr(MaxKDFIterations)}, true},
		{"below the minimum", Params{Type: "pbkdf2", Iterations: intPtr(MinKDFIterations - 1)}, false},
		{"above the ceiling", Params{Type: "pbkdf2", Iterations: intPtr(MaxKDFIterations + 1)}, false},
		{"missing iterations", Params{Type: "pbkdf2"}, false},
		{"a pbkdf2 alias", Params{Type: "pbkdf2-sha256", Iterations: intPtr(1000)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCost(tc.p)
			if tc.ok && err != nil {
				t.Fatalf("got %v, want nil", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("got nil, want an error")
			}
		})
	}
}

func TestValidateCostArgon2(t *testing.T) {
	within := func(v int) *int { return intPtr(v) }
	for _, tc := range []struct {
		name string
		p    Params
		ok   bool
	}{
		{"within range", Params{Type: "argon2id", Time: within(4), Memory: within(65536), CPUs: within(4)}, true},
		{"time below the minimum", Params{Type: "argon2id", Time: within(MinArgon2Time - 1), Memory: within(65536), CPUs: within(4)}, false},
		{"time above the ceiling", Params{Type: "argon2id", Time: within(MaxArgon2Time + 1), Memory: within(65536), CPUs: within(4)}, false},
		{"memory below the minimum", Params{Type: "argon2id", Time: within(4), Memory: within(MinArgon2Memory - 1), CPUs: within(4)}, false},
		{"memory above the ceiling", Params{Type: "argon2id", Time: within(4), Memory: within(MaxArgon2Memory + 1), CPUs: within(4)}, false},
		{"parallelism below the minimum", Params{Type: "argon2id", Time: within(4), Memory: within(65536), CPUs: within(MinArgon2Parallel - 1)}, false},
		{"parallelism above the ceiling", Params{Type: "argon2id", Time: within(4), Memory: within(65536), CPUs: within(MaxArgon2Parallel + 1)}, false},
		{"missing cost", Params{Type: "argon2i"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCost(tc.p)
			if tc.ok && err != nil {
				t.Fatalf("got %v, want nil", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("got nil, want an error")
			}
		})
	}
}

func TestValidateCostUnsupportedType(t *testing.T) {
	err := ValidateCost(Params{Type: "sha256-crypt"})
	if err == nil {
		t.Fatal("an unsupported type was accepted")
	}
}

func TestPBKDF2FloorFor(t *testing.T) {
	for _, tc := range []struct {
		hashAlgo string
		policy   CostPolicy
		want     int
	}{
		{"sha1", CallerSuppliedCredential, 1_300_000},
		{"sha256", CallerSuppliedCredential, 600_000},
		{"sha384", CallerSuppliedCredential, 210_000},
		{"sha512", CallerSuppliedCredential, 210_000},
		{"sha3-256", CallerSuppliedCredential, MinPBKDF2Iterations},
		{"sha256", LibraryGeneratedCredential, MinPBKDF2Iterations},
		{"sha512", LibraryGeneratedCredential, MinPBKDF2Iterations},
	} {
		if got := PBKDF2FloorFor(tc.hashAlgo, tc.policy); got != tc.want {
			t.Errorf("PBKDF2FloorFor(%q, %d) = %d, want %d", tc.hashAlgo, tc.policy, got, tc.want)
		}
	}
}

func TestCostPolicyZeroValueIsCallerSupplied(t *testing.T) {
	var unset CostPolicy
	if unset != CallerSuppliedCredential {
		t.Fatal("the zero CostPolicy is not CallerSuppliedCredential; a forgotten argument would grant the exemption")
	}
}

// TestArgon2BoundsMatchTheKeyslotsCostTable pins the Cost inheritance table of
// keyslots engineering.md: a create floor of 64 MiB, a create ceiling of
// 4 GiB memory, time 10000 and 255 threads, and an accept floor of 8 KiB. The
// read-side check accepts the accept floor and both ceilings and refuses one
// past each.
func TestArgon2BoundsMatchTheKeyslotsCostTable(t *testing.T) {
	if MinArgon2MemoryKB != 65536 {
		t.Errorf("create floor MinArgon2MemoryKB = %d, want 65536", MinArgon2MemoryKB)
	}
	if MaxArgon2Memory != 4*1024*1024 || MaxArgon2Time != 10000 || MaxArgon2Parallel != 255 {
		t.Errorf("create ceiling = memory %d KiB, time %d, %d threads; want 4194304, 10000, 255",
			MaxArgon2Memory, MaxArgon2Time, MaxArgon2Parallel)
	}
	if MinArgon2Memory != 8 {
		t.Errorf("accept floor MinArgon2Memory = %d KiB, want 8", MinArgon2Memory)
	}

	params := func(time, memory, cpus int) Params {
		return Params{Type: "argon2id", Time: &time, Memory: &memory, CPUs: &cpus}
	}
	for _, ok := range []Params{
		params(MinArgon2Time, MinArgon2Memory, MinArgon2Parallel),
		params(MaxArgon2Time, MaxArgon2Memory, MaxArgon2Parallel),
	} {
		if err := ValidateCost(ok); err != nil {
			t.Errorf("ValidateCost(time %d, memory %d, cpus %d) = %v, want accepted", *ok.Time, *ok.Memory, *ok.CPUs, err)
		}
	}
	for name, bad := range map[string]Params{
		"memory below the accept floor": params(1, MinArgon2Memory-1, 1),
		"memory above the ceiling":      params(1, MaxArgon2Memory+1, 1),
		"time above the ceiling":        params(MaxArgon2Time+1, MinArgon2Memory, 1),
		"threads above the ceiling":     params(1, MinArgon2Memory, MaxArgon2Parallel+1),
	} {
		if err := ValidateCost(bad); err == nil {
			t.Errorf("%s: ValidateCost accepted it", name)
		}
	}
}

// TestPBKDF2CeilingIsTheReadersBound pins keyslots engineering.md, PBKDF2
// calibration and Fixed iteration counts: the write ceiling is 100,000,000,
// and the read check accepts a count at it and refuses one past it. The write
// side is held to the same constant by pkg/luks2's forcedPBKDF2Iterations tests.
func TestPBKDF2CeilingIsTheReadersBound(t *testing.T) {
	if MaxKDFIterations != 100_000_000 {
		t.Fatalf("MaxKDFIterations = %d, want 100000000", MaxKDFIterations)
	}
	at, past := MaxKDFIterations, MaxKDFIterations+1
	if err := ValidateCost(Params{Type: "pbkdf2", Hash: "sha256", Iterations: &at}); err != nil {
		t.Errorf("the read check refuses a count at the ceiling: %v", err)
	}
	if err := ValidateCost(Params{Type: "pbkdf2", Hash: "sha256", Iterations: &past}); err == nil {
		t.Error("the read check accepts a count past the ceiling")
	}
}
