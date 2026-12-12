package factory

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"
)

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

var proofTestMACs = [][6]byte{
	{0x00, 0x07, 0x29, 0x55, 0x35, 0x57},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
	{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8},
	{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01},
}

// TestProof22MatchesReferencePayload fixes the payload to the vector published
// with the reference generator (rss.py, zte_modem_tools#20) for the same MACs.
func TestProof22MatchesReferencePayload(t *testing.T) {
	serverMac := [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	clientMac := [6]byte{0x54, 0x32, 0x21, 0x12, 0x34, 0x45}
	const want = "apjdapalapjdafpemlbolledllsfmlelllfdllzsllqfmlbllltvllqallltllzkllqfmlbllltvllqallltllzk"
	if got := string(wordsToLE(buildProof22(serverMac, clientMac))); got != want {
		t.Errorf("payload =\n %q\nwant\n %q", got, want)
	}
}

// TestProofWordMaps checks the two lookup tables directly: every header word
// must decode to the value it was found for, and every MAC byte must have a
// word that decodes back to that byte.
func TestProofWordMaps(t *testing.T) {
	for want, word := range map[uint32]uint32{0: proofHeaderWords[0], 1: proofHeaderWords[1], 5767: proofHeaderWords[2]} {
		if got := powMod(word, 0x1687, 0x7561); got != want {
			t.Errorf("header word %#x decodes to %d, want %d", word, got, want)
		}
	}
	for b := 0; b < 256; b++ {
		if got := byte(powMod(proofMacWords[b], 1, 5767)); got != byte(b) {
			t.Errorf("MAC word for byte %#x decodes to %#x", b, got)
		}
	}
}

// TestProof22DeviceCheck feeds the rerand22 payload to the replicated
// device-side check for every key index the handshake can pick and a range of
// device/client MACs.
func TestProof22DeviceCheck(t *testing.T) {
	for _, serverMac := range proofTestMACs {
		for _, clientMac := range proofTestMACs {
			words := buildProof22(serverMac, clientMac)
			if len(words) != 22 {
				t.Fatalf("buildProof22 = %d words, want 22", len(words))
			}
			payload := wordsToLE(words)
			for idx := 0; idx < 60; idx++ {
				if !deviceCheckV3(payload, serverMac, clientMac, idx) {
					t.Errorf("22-word payload for device %x and client %x rejected at key index %d", serverMac, clientMac, idx)
				}
			}
		}
	}
}

// TestProof34DeviceCheck feeds the rerand34 payload to the replicated
// device-side check the same way.
func TestProof34DeviceCheck(t *testing.T) {
	for _, serverMac := range proofTestMACs {
		for _, clientMac := range proofTestMACs {
			words := buildProof34(serverMac, clientMac)
			if len(words) != 34 {
				t.Fatalf("buildProof34 = %d words, want 34", len(words))
			}
			payload := wordsToLE(words)
			for idx := 0; idx < 60; idx++ {
				if !deviceCheckV3(payload, serverMac, clientMac, idx) {
					t.Errorf("34-word payload for device %x and client %x rejected at key index %d", serverMac, clientMac, idx)
				}
			}
		}
	}
}

// TestProofRejectsWrongMACs checks the replicated check is not trivially
// satisfied: a payload built for one set of MACs must not pass for another.
func TestProofRejectsWrongMACs(t *testing.T) {
	serverMac, clientMac := proofTestMACs[0], proofTestMACs[1]
	otherClient := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x58}
	otherServer := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x56}
	for _, build := range []struct {
		name string
		gen  func(server, client [6]byte) []uint32
	}{
		{ProofRerand22, buildProof22},
		{ProofRerand34, buildProof34},
	} {
		payload := wordsToLE(build.gen(serverMac, clientMac))
		if deviceCheckV3(payload, serverMac, otherClient, 28) {
			t.Errorf("%s: accepted a payload for another client MAC", build.name)
		}
		if deviceCheckV3(payload, otherServer, clientMac, 28) {
			t.Errorf("%s: accepted a payload for another device MAC", build.name)
		}
	}
}

// TestProofRejectsTamperedHeader checks that a payload whose header no longer
// selects exponent 1 is rejected, which is what makes the MAC bytes travel as
// they are.
func TestProofRejectsTamperedHeader(t *testing.T) {
	serverMac, clientMac := proofTestMACs[0], proofTestMACs[1]

	// 22-word layout: a header word that decodes to 0 in place of the one
	// that decodes to 1 makes the exponent 0*idx + 0 = 0.
	words := buildProof22(serverMac, clientMac)
	words[1] = proofHeaderWords[0]
	payload := wordsToLE(words)
	for idx := 0; idx < 60; idx++ {
		if deviceCheckV3(payload, serverMac, clientMac, idx) {
			t.Errorf("22-word payload with exponent 0 accepted at key index %d", idx)
		}
	}

	// 34-word layout: [1, 1, 0, 9893] selects exponent idx+1 instead of 1.
	words = buildProof34(serverMac, clientMac)
	words[0] = 1
	payload = wordsToLE(words)
	for idx := 1; idx < 60; idx++ {
		if deviceCheckV3(payload, serverMac, clientMac, idx) {
			t.Errorf("34-word payload with exponent %d accepted at key index %d", idx+1, idx)
		}
	}
}
