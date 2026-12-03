package factory

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestParseReRandResponseValid tests successful parsing of a valid re_rand response.
func TestParseReRandResponseValid(t *testing.T) {
	f := &Factory{clientRand: 15}
	// Fixture: re_rand=42&30&<6 MAC bytes>
	macBytes := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	body := append([]byte("re_rand=42&30&"), macBytes...)

	ver := f.parseReRandResponse(body)

	if ver != VersionV3 {
		t.Errorf("parseReRandResponse returned version %d, want %d", ver, VersionV3)
	}
	if f.serverRand != 42 {
		t.Errorf("serverRand = %d, want 42", f.serverRand)
	}
	if f.serverMac != [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF} {
		t.Errorf("serverMac = %v, want [0xAA 0xBB 0xCC 0xDD 0xEE 0xFF]", f.serverMac)
	}
	if f.key == nil {
		t.Error("key not set after parsing")
	}
}

// TestParseReRandResponseInvalid tests that invalid responses don't crash.
func TestParseReRandResponseInvalid(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"no re_rand prefix", []byte("random=42&30&AABBCCDDEEFF")},
		{"missing first &", []byte("re_rand=42AABBCCDDEEFF")},
		{"missing second &", []byte("re_rand=42&30AABBCCDDEEFF")},
		{"short MAC", []byte("re_rand=42&30&AABBCCDDEE")},
		{"non-numeric rand", []byte("re_rand=abc&30&AABBCCDDEEFF")},
		{"empty body", []byte("")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &Factory{clientRand: 15}
			ver := f.parseReRandResponse(tc.body)
			if ver != VersionV3 {
				t.Errorf("parseReRandResponse returned version %d, want %d (fallback)", ver, VersionV3)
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

	key := getKeyPool(VersionV3, r, newR)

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
