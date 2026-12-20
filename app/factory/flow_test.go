package factory

import (
	"bytes"
	"math/rand"
	"strconv"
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

// TestTokenValue checks the leading-integer parser shared by the newrand and
// mipsrand branch tokens.
func TestTokenValue(t *testing.T) {
	cases := []struct {
		body  string
		token string
		want  int
		ok    bool
	}{
		{"newrand=42", "newrand=", 42, true},
		{"newrand=42\r\n", "newrand=", 42, true},
		{"prefix mipsrand= 17 trailing", "mipsrand=", 17, true},
		{"newrand=-1", "newrand=", -1, true},
		{"newrand=abc", "newrand=", 0, false},
		{"newrand=", "newrand=", 0, false},
		{"other=42", "newrand=", 0, false},
	}
	for _, tc := range cases {
		got, ok := tokenValue(tc.body, tc.token)
		if got != tc.want || ok != tc.ok {
			t.Errorf("tokenValue(%q, %q) = (%d, %v), want (%d, %v)", tc.body, tc.token, got, ok, tc.want, tc.ok)
		}
	}
}

// decodeSendInfo splits a plaintext SendInfo command into its declared word
// count and payload bytes.
func decodeSendInfo(cmd []byte) (int, []byte, bool) {
	const prefix = "SendInfo.gch?info="
	if !bytes.HasPrefix(cmd, []byte(prefix)) {
		return 0, nil, false
	}
	bar := bytes.IndexByte(cmd, '|')
	if bar < 0 {
		return 0, nil, false
	}
	n, err := strconv.Atoi(string(cmd[len(prefix):bar]))
	if err != nil {
		return 0, nil, false
	}
	payload := cmd[bar+1:]
	if len(payload) != n*4 {
		return 0, nil, false
	}
	return n, payload, true
}

// TestMConstants pins the two fixed segments and their order in the M branch
// SendInfo sequence, plus the fixed encoding exponent and modulus.
func TestMConstants(t *testing.T) {
	if got, want := macConstA[:], []byte{0x00, 0xFF, 0x72, 0x46, 0x34, 0x21}; !bytes.Equal(got, want) {
		t.Errorf("macConstA = %x, want %x", got, want)
	}
	if got, want := macConstB[:], []byte{0x00, 0xFF, 0x72, 0x46, 0x34, 0x11}; !bytes.Equal(got, want) {
		t.Errorf("macConstB = %x, want %x", got, want)
	}
	if fixedKeyExp != 0x17 || mod != 0x9E9 {
		t.Errorf("M encoding parameters = (%#x, %#x), want (0x17, 0x9E9)", fixedKeyExp, mod)
	}
}

// TestBuildMIPSSendInfo verifies the M branch SendInfo command: 24 words
// behind "SendInfo.gch?info=24|" that pass the device-side power() check, with
// the client MAC followed by macConstA and macConstB.
func TestBuildMIPSSendInfo(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	cmd := buildMIPSSendInfo(clientMac, rand.New(rand.NewSource(7)))
	words, payload, ok := decodeSendInfo(cmd)
	if !ok {
		t.Fatalf("buildMIPSSendInfo returned a malformed command: %q", cmd)
	}
	if words != 24 {
		t.Errorf("info count = %d, want 24", words)
	}
	if !verifyPayload(payload, clientMac) {
		t.Error("M SendInfo payload fails device-side verification for the client MAC")
	}
	if verifyPayload(payload, [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x58}) {
		t.Error("M SendInfo payload accepted for another client MAC")
	}
	decoded := make([]byte, 24)
	for i := range decoded {
		decoded[i] = power(uint32(payload[4*i]) | uint32(payload[4*i+1])<<8 | uint32(payload[4*i+2])<<16 | uint32(payload[4*i+3])<<24)
	}
	wantPrefix := append(append(clientMac[:], macConstA[:]...), macConstB[:]...)
	if !bytes.Equal(decoded[:18], wantPrefix) {
		t.Errorf("M SendInfo decoded prefix = %x, want %x", decoded[:18], wantPrefix)
	}

	again := buildMIPSSendInfo(clientMac, rand.New(rand.NewSource(7)))
	if !bytes.Equal(cmd, again) {
		t.Error("buildMIPSSendInfo is not deterministic for a fixed random source")
	}
}

// TestVerifyPayloadEmpty checks that verifyPayload rejects an empty payload
// without indexing into it.
func TestVerifyPayloadEmpty(t *testing.T) {
	if verifyPayload(nil, [6]byte{}) {
		t.Error("verifyPayload(nil, ...) = true, want false")
	}
}

// TestGetKeyPoolMDerivation verifies that the M branch uses the kgB pool from
// qqiu13/Zte_Onu_go and the same seed formula as V2/V3.
func TestGetKeyPoolMDerivation(t *testing.T) {
	r, mipsRand := 17, 23
	expectedIdx := ((0x1000193*r)&0x3F ^ mipsRand) % 60

	key, err := getKeyPool(VersionM, r, mipsRand)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 24 {
		t.Errorf("getKeyPool(VersionM) returned %d bytes, want 24", len(key))
	}
	expectedKey := make([]byte, 24)
	for i := range 24 {
		expectedKey[i] = (AesKeyPoolM[expectedIdx+i] ^ 0xA5) & 0xFF
	}
	if !bytes.Equal(key, expectedKey) {
		t.Errorf("derived key does not match expected M key for index %d", expectedIdx)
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
		{"M negative mipsrand", VersionM, 30, -1},
		{"M mipsrand 60", VersionM, 30, 60},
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
