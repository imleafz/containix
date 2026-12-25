package e2e

import "testing"

func TestProblemAllowedExactAndWildcard(t *testing.T) {
	cases := []struct {
		name    string
		problem string
		pattern string
		want    bool
	}{
		{"exact", "console.error:boom", "console.error:boom", true},
		{"exact mismatch", "console.error:boom", "console.error:other", false},
		{"no substring match", "console.error:boom", "boom", false},
		{"wildcard around", "console.error:boom", "console.error:*", true},
		{"wildcard middle", "network:failed:http://x/a.js:net::ERR_FAILED", "network:failed:*ERR_FAILED", true},
		{"wildcard middle mismatch", "network:failed:http://x/a.js:net::ERR_FAILED", "network:failed:*ERR_OTHER*", false},
		{"wildcard prefix only", "page:error:uncaught", "*uncaught", true},
		{"wildcard whole", "anything", "*", true},
		{"empty pattern", "anything", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := problemAllowed(tc.problem, tc.pattern); got != tc.want {
				t.Fatalf("problemAllowed(%q, %q) = %v, want %v", tc.problem, tc.pattern, got, tc.want)
			}
		})
	}
}

func TestFilterProblemsDedupeAndAllowlist(t *testing.T) {
	problems := []string{
		"console.error:expected",
		"console.error:expected",
		"console.error:boom",
		"network:http500:http://x/api",
		"",
	}
	allow := []string{"console.error:expected", "network:http500:http://x/api"}
	got := filterProblems(problems, allow)
	if len(got) != 1 || got[0] != "console.error:boom" {
		t.Fatalf("filterProblems = %v, want only console.error:boom", got)
	}
	// 无通配的允许项只做精确匹配，不会像旧子串实现那样吞掉其它问题。
	if got := filterProblems([]string{"console.error:unexpected"}, []string{"unexpected"}); len(got) != 1 {
		t.Fatalf("substring allowlist unexpectedly matched: %v", got)
	}
}
