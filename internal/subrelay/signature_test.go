package subrelay

import (
	"testing"
	"time"
)

func TestSignatureBindsRequestAndExpires(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	now := time.Unix(1700000000, 0)
	ts := "1700000000"
	sig := Sign(secret, "42", "GET", "/api/v1/subscriptions/token?format=mihomo", ts, "0123456789abcdef01234567", "203.0.113.8", "client", "etag")
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/token?format=mihomo", ts, "0123456789abcdef01234567", "203.0.113.8", "client", "etag", sig, now); err != nil {
		t.Fatal(err)
	}
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/other", ts, "0123456789abcdef01234567", "203.0.113.8", "client", "etag", sig, now); err == nil {
		t.Fatal("signature accepted for a different request")
	}
	if err := Verify(secret, "43", "GET", "/api/v1/subscriptions/token?format=mihomo", ts, "0123456789abcdef01234567", "203.0.113.8", "client", "etag", sig, now); err == nil {
		t.Fatal("signature accepted for a different relay")
	}
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/token?format=mihomo", ts, "0123456789abcdef01234567", "203.0.113.8", "client", "etag", sig, now.Add(MaxClockSkew+time.Second)); err == nil {
		t.Fatal("expired signature accepted")
	}
}

func TestControlSignatureBindsBodyAndRelay(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	now := time.Unix(1700000000, 0)
	body := []byte(`{"build":"123"}`)
	signature := SignControl(secret, "42", "POST", "/api/v1/subscription-relay/heartbeat", "1700000000", "0123456789abcdef01234567", body)
	if err := VerifyControl(secret, "42", "POST", "/api/v1/subscription-relay/heartbeat", "1700000000", "0123456789abcdef01234567", body, signature, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyControl(secret, "42", "POST", "/api/v1/subscription-relay/heartbeat", "1700000000", "0123456789abcdef01234567", []byte(`{"build":"old"}`), signature, now); err == nil {
		t.Fatal("control signature accepted a different body")
	}
}

func TestSignatureConditionallyBindsAgePublicKeyWithBackwardCompatibility(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	now := time.Unix(1700000000, 0)
	ts := "1700000000"
	nonce := "0123456789abcdef01234567"

	// Empty agePublicKey must produce the exact same HMAC as omitting it (backward compat with live relays).
	sigWithout := Sign(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "")
	sigEmpty := Sign(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "", "")
	if sigWithout != sigEmpty {
		t.Fatalf("empty agePublicKey changed signature: %s vs %s", sigWithout, sigEmpty)
	}
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "", sigWithout, now, ""); err != nil {
		t.Fatalf("verify with empty agePublicKey failed: %v", err)
	}

	// Non-empty agePublicKey is bound into the HMAC and tampering fails verification.
	ageKey := "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
	sigWith := Sign(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "", ageKey)
	if sigWith == sigWithout {
		t.Fatal("agePublicKey did not affect signature")
	}
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "", sigWith, now, ageKey); err != nil {
		t.Fatalf("verify with agePublicKey failed: %v", err)
	}
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "", sigWith, now, "age1different"); err == nil {
		t.Fatal("verify accepted tampered agePublicKey")
	}
	if err := Verify(secret, "42", "GET", "/api/v1/subscriptions/token", ts, nonce, "203.0.113.8", "client", "", sigWith, now); err == nil {
		t.Fatal("verify without agePublicKey unexpectedly accepted signed agePublicKey")
	}
}
