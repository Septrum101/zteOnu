package factory

import (
	"bytes"
	"encoding/binary"
	"math/big"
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

// TestBuildV3PayloadStructure verifies the payload structure matches the expected format.
func TestBuildV3PayloadStructure(t *testing.T) {
	serverMac := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	clientMac := [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}

	payload := buildV3Payload(serverMac, clientMac)

	// Payload should be 23 uint32s = 92 bytes
	if len(payload) != 92 {
		t.Errorf("buildV3Payload length = %d, want 92", len(payload))
	}

	// Verify structure by decoding as little-endian uint32 array
	values := make([]uint32, 23)
	for i := range 23 {
		values[i] = binary.LittleEndian.Uint32(payload[i*4 : i*4+4])
	}

	// Check header
	if values[0] != 0 || values[1] != 1 || values[2] != 0 || values[3] != 2 {
		t.Errorf("header = [%d,%d,%d,%d], want [0,1,0,2]", values[0], values[1], values[2], values[3])
	}

	// Check server MAC (indices 4-9)
	for i, expected := range serverMac {
		if values[4+i] != uint32(expected) {
			t.Errorf("serverMac[%d] = %d, want %d", i, values[4+i], expected)
		}
	}

	// Check client MAC (indices 10-15)
	for i, expected := range clientMac {
		if values[10+i] != uint32(expected) {
			t.Errorf("clientMac[%d] = %d, want %d", i, values[10+i], expected)
		}
	}

	// Check trailer (indices 16-22)
	trailer := []uint32{0, 255, 114, 70, 52, 17, 0}
	for i, expected := range trailer {
		if values[16+i] != expected {
			t.Errorf("trailer[%d] = %d, want %d", i, values[16+i], expected)
		}
	}
}

// TestBuildV3PayloadDeterministic verifies that the same input always produces the same output.
func TestBuildV3PayloadDeterministic(t *testing.T) {
	serverMac := [6]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01}
	clientMac := [6]byte{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC}

	payload1 := buildV3Payload(serverMac, clientMac)
	payload2 := buildV3Payload(serverMac, clientMac)

	if !bytes.Equal(payload1, payload2) {
		t.Error("buildV3Payload is not deterministic for the same input")
	}
}

// TestBuildV3PayloadVariousMACs tests payload generation for various MAC addresses.
func TestBuildV3PayloadVariousMACs(t *testing.T) {
	cases := []struct {
		serverMac [6]byte
		clientMac [6]byte
	}{
		{[6]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, [6]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
		{[6]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, [6]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{[6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}, [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}},
	}

	for _, tc := range cases {
		payload := buildV3Payload(tc.serverMac, tc.clientMac)
		if len(payload) != 92 {
			t.Errorf("buildV3Payload length for %v/%v = %d, want 92", tc.serverMac, tc.clientMac, len(payload))
		}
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

// deviceCheckV3 replicates do_check_client, the check the 2024-2026 firmware
// runs on a V3 SendInfo payload (reversed in zte_modem_tools#20). Each of the
// four header values w is taken to w^5767 mod 30049; the results are combined
// with the key index into an exponent and a modulus, and every later value is
// taken to that power modulo that modulus, keeping the low byte. The first six
// bytes must be the device MAC and a later six-byte group the client MAC.
func deviceCheckV3(payload []byte, serverMac, clientMac [6]byte, idx int) bool {
	if len(payload) < 40 || len(payload)%4 != 0 {
		return false
	}
	word := func(i int) *big.Int {
		return new(big.Int).SetUint64(uint64(binary.LittleEndian.Uint32(payload[4*i:])))
	}
	const selectExp, selectMod = 0x1687, 0x7561 // a header value is taken to w^selectExp mod selectMod
	selected := func(i int) *big.Int {
		return new(big.Int).Exp(word(i), big.NewInt(selectExp), big.NewInt(selectMod))
	}
	scaled := func(i int) *big.Int {
		p := selected(i)
		return p.Mul(p, big.NewInt(int64(idx)))
	}
	// exponent = selected(0)*idx + selected(1); modulus = selected(2)*idx + selected(3)
	exponent := scaled(0)
	exponent.Add(exponent, selected(1))
	modulus := scaled(2)
	modulus.Add(modulus, selected(3))

	decoded := make([]byte, len(payload)/4-4)
	for i := range decoded {
		r := new(big.Int).Exp(word(4+i), exponent, modulus)
		decoded[i] = byte(r.Uint64() & 0xff)
	}
	if !bytes.Equal(decoded[:6], serverMac[:]) {
		return false
	}
	for i := 6; i < len(decoded); i++ {
		if (i+1)%6 == 0 && bytes.Equal(decoded[i-5:i+1], clientMac[:]) {
			return true
		}
	}
	return false
}

// TestBuildV3PayloadDeviceCheck feeds the generated payload to the replicated
// device-side check for every key index the handshake can pick and a range of
// MACs, the way verifyPayload covers the V2 payload.
func TestBuildV3PayloadDeviceCheck(t *testing.T) {
	macs := [][6]byte{
		{0x00, 0x07, 0x29, 0x55, 0x35, 0x57},
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8},
		{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01},
	}
	for _, serverMac := range macs {
		for _, clientMac := range macs {
			payload := buildV3Payload(serverMac, clientMac)
			for idx := 0; idx < 60; idx++ {
				if !deviceCheckV3(payload, serverMac, clientMac, idx) {
					t.Errorf("payload for device %x and client %x rejected at key index %d", serverMac, clientMac, idx)
				}
			}
		}
	}

	// The check is not trivially satisfied: it rejects a payload built for
	// another MAC, and one whose header no longer makes the exponent 1, which
	// is what lets the MAC bytes travel as they are.
	serverMac, clientMac := macs[3], macs[0]
	payload := buildV3Payload(serverMac, clientMac)
	if deviceCheckV3(payload, serverMac, [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x58}, 28) {
		t.Error("accepted a payload for another client MAC")
	}
	if deviceCheckV3(payload, [6]byte{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF9}, clientMac, 28) {
		t.Error("accepted a payload for another device MAC")
	}
	otherHeader := append([]byte(nil), payload...)
	binary.LittleEndian.PutUint32(otherHeader[4:8], 2) // header [0, 2, 0, 2]: exponent 2
	if deviceCheckV3(otherHeader, serverMac, clientMac, 28) {
		t.Error("accepted a payload whose header does not select exponent 1")
	}
}
