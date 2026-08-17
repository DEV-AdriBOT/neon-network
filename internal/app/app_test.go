package app

import "testing"

func TestNormalizeHostname(t *testing.T) {
	valid := []string{"demo.web", "my-site.neon", "x.y.tech"}
	for _, input := range valid {
		if got, err := normalizeHostname(input); err != nil || got != input {
			t.Fatalf("%q: got %q, %v", input, got, err)
		}
	}
	invalid := []string{"demo", "-bad.web", "bad_.web", ".web", "bad..web"}
	for _, input := range invalid {
		if _, err := normalizeHostname(input); err == nil {
			t.Fatalf("expected %q to fail", input)
		}
	}
}
func TestPasswordHash(t *testing.T) {
	hash, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword(hash, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if verifyPassword(hash, "wrong") {
		t.Fatal("invalid password accepted")
	}
}
func TestPublicIPFilter(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fd00::1"} {
		if safePublicIP(ip) {
			t.Fatalf("private address allowed: %s", ip)
		}
	}
	if !safePublicIP("1.1.1.1") {
		t.Fatal("public address rejected")
	}
}
