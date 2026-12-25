package auth

import (
	"encoding/base32"
	"testing"
	"time"
)

// The SHA-1 examples of RFC 6238, appendix B, with their last 6 digits.
func TestTOTPExamples(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for at, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := TOTPCode(secret, at/30); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
		if step, ok := CheckTOTP(secret, want, time.Unix(at, 0), 0); !ok || step != at/30 {
			t.Errorf("at %d: refused", at)
		}
	}
}

func TestCheckTOTP(t *testing.T) {
	secret := TOTPSecret()
	if len(secret) != 32 || secret == TOTPSecret() {
		t.Fatalf("secret %q", secret)
	}
	now := time.Unix(1_800_000_015, 0)
	step := now.Unix() / 30
	for diff, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if got, ok := CheckTOTP(secret, TOTPCode(secret, step+diff), now, 0); ok != want || ok && got != step+diff {
			t.Errorf("code of step %+d: %v (%d)", diff, ok, got)
		}
	}
	code := TOTPCode(secret, step)
	if _, ok := CheckTOTP(secret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Error("apps show a space in the middle")
	}
	for used, want := range map[int64]bool{step - 1: true, step: false, step + 1: false} {
		if _, ok := CheckTOTP(secret, code, now, used); ok != want {
			t.Errorf("used up to %+d: %v", used-step, ok)
		}
	}
	for _, bad := range []string{"", "000000 0", "12345", code + "0", "abcdef"} {
		if _, ok := CheckTOTP(secret, bad, now, 0); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, ok := CheckTOTP("", TOTPCode("", step), now, 0); ok {
		t.Error("accepted without a secret")
	}
}
