package factory

import (
	"bytes"
	"strings"
	"testing"
)

// TestParseReRandResponseValid tests successful parsing of a valid re_rand response.
func TestParseReRandResponseValid(t *testing.T) {
	f := &Factory{clientRand: 15}
	// Fixture: re_rand=42&30&<6 MAC bytes>
	macBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	body := append([]byte("re_rand=42&30&"), macBytes...)

	ver, err := f.parseReRandResponse(body)
	if err != nil {
		t.Fatalf("parseReRandResponse: %v", err)
	}

	if ver != VersionV3 {
		t.Errorf("parseReRandResponse returned version %d, want %d", ver, VersionV3)
	}
	if f.serverMac != [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF} {
		t.Errorf("serverMac = %v, want [0xAA 0xBB 0xCC 0xDD 0xEE 0xFF]", f.serverMac)
	}
	wantKey, _ := getKeyPool(VersionV3, 15, 42)
	if !bytes.Equal(f.key, wantKey) {
		t.Errorf("key = %x, want the key for client rand 15 and re_rand 42 (%x)", f.key, wantKey)
	}
}

// TestParseReRandResponseInvalid tests that a reply which does not fit the
// re_rand=N&M&<mac> format, or carries a rand out of range, is an error that
// leaves the key unset: the flow has to stop at SendSq instead of failing
// later on an empty key.
func TestParseReRandResponseInvalid(t *testing.T) {
	macBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	cases := []struct {
		name    string
		body    []byte
		wantErr string
	}{
		{"no re_rand prefix", []byte("random=42&30&AABBCCDDEEFF"), "malformed re_rand response"},
		{"missing first &", []byte("re_rand=42AABBCCDDEEFF"), "malformed re_rand response"},
		{"missing second &", []byte("re_rand=42&30AABBCCDDEEFF"), "malformed re_rand response"},
		{"short MAC", append([]byte("re_rand=42&30&"), macBytes[:4]...), "malformed re_rand response"},
		{"non-numeric rand", append([]byte("re_rand=abc&30&"), macBytes...), "malformed re_rand response"},
		{"empty body", []byte(""), "malformed re_rand response"},
		{"rand above 59", append([]byte("re_rand=60&30&"), macBytes...), "out of range"},
		{"negative rand", append([]byte("re_rand=-1&30&"), macBytes...), "out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &Factory{clientRand: 15}
			ver, err := f.parseReRandResponse(tc.body)
			if err == nil {
				t.Fatalf("parseReRandResponse(%q) = version %d, want an error", tc.body, ver)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to mention %q", err, tc.wantErr)
			}
			if f.key != nil {
				t.Errorf("key %x derived from an invalid reply", f.key)
			}
		})
	}
}

// TestGetKeyPoolV3Derivation verifies that V3 key derivation matches the expected formula.
func TestGetKeyPoolV3Derivation(t *testing.T) {
	// V3 key index = ((0x1000193*r)&0x3F ^ newR) % 60
	// With r=15, newR=42: ((0x1000193*15)&0x3F ^ 42) % 60
	r := 15
	newR := 42
	expected_idx := ((0x1000193*r)&0x3F ^ newR) % 60

	key, err := getKeyPool(VersionV3, r, newR)
	if err != nil {
		t.Fatal(err)
	}

	// Verify key is 24 bytes
	if len(key) != 24 {
		t.Errorf("getKeyPool(VersionV3) returned %d bytes, want 24", len(key))
	}

	// Verify the key matches what we expect from AesKeyPool2025[expected_idx:expected_idx+24]
	expectedKey := make([]byte, 24)
	for i := range 24 {
		expectedKey[i] = (AesKeyPool2025[expected_idx+i] ^ 0xA5) & 0xFF
	}

	if !bytes.Equal(key, expectedKey) {
		t.Errorf("derived key does not match expected key for index %d", expected_idx)
	}
}

// TestGetKeyPoolRange tests that a value the pools cannot serve is reported as
// an error instead of slicing out of range.
func TestGetKeyPoolRange(t *testing.T) {
	cases := []struct {
		name    string
		version uint8
		r       int
		newR    int
	}{
		{"V1 negative", VersionV1, -1, 0},
		{"V1 past the end of the pool", VersionV1, 73, 0},
		{"V2 negative newrand", VersionV2, 30, -1},
		{"V2 newrand 60", VersionV2, 30, 60},
		{"V3 negative re_rand", VersionV3, 30, -1},
		{"V3 re_rand 60", VersionV3, 30, 60},
		{"unknown version", 7, 30, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if key, err := getKeyPool(tc.version, tc.r, tc.newR); err == nil {
				t.Errorf("getKeyPool(%d, %d, %d) = %x, want an error", tc.version, tc.r, tc.newR, key)
			}
		})
	}

	// The last second whose key still fits in the 96-byte V1 pool.
	if _, err := getKeyPool(VersionV1, len(AesKeyPool)-24, 0); err != nil {
		t.Errorf("getKeyPool at the last valid V1 index: %v", err)
	}
}
