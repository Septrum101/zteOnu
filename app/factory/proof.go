package factory

import (
	"encoding/binary"
	"sync"
)

// V3 (re_rand) firmware proves the client MAC with a SendInfo payload made of
// little-endian uint32 words. Two layouts are known to be accepted, and both
// pass the device-side do_check_client check reversed in zte_modem_tools#20:
//
//   - ProofRerand22 (2024/2025 firmware): four header words, then the device
//     MAC, the client MAC and the client MAC again, every byte encoded as a
//     word that decodes back to it (22 words).
//   - ProofRerand34 (2026 firmware): four header words [0, 1, 0, 9893], then
//     the raw device MAC, the client MAC twice and a fixed 12-byte trailer
//     (34 words).
//
// The device takes each of the four header words w to w^5767 mod 30049 and
// combines the results with the session key index into the exponent and the
// modulus used to decode every later word, keeping the low byte. Both headers
// above make the key index drop out and select exponent 1 and modulus 5767, so
// a MAC byte decodes to itself as long as its word is a preimage of it.
const (
	ProofRerand22 = "rerand22"
	ProofRerand34 = "rerand34"
)

// proofAlphabet is the alphabet the reference generator draws its four-byte
// words from. The device only decodes the words, but using the same alphabet
// keeps the generated payload byte-identical to the reference tools, which in
// turn lets their published vectors cross-check this implementation.
const proofAlphabet = "lmaoztebcdfghijknpqrsuvwxy"

// proofMacWordBytes is the "00FF72463411" trailer repeated twice; the 34-word
// layout appends it after the two client MAC copies.
var proof34Trailer = []byte{0x00, 0xFF, 0x72, 0x46, 0x34, 0x11, 0x00, 0xFF, 0x72, 0x46, 0x34, 0x11}

var (
	// proofTablesOnce guards the lookup tables below. They are built on first
	// use, so V1/V2 runs do not pay for the alphabet search.
	proofTablesOnce sync.Once
	// proofHeaderWords holds words that decode to 0, 1 and 5767. The 22-word
	// header is [0, 1, 0, 5767] in decoded values, so it is built from
	// proofHeaderWords[0], [1], [0] and [2].
	proofHeaderWords [3]uint32
	// proofMacWords[b] is a word that decodes to byte b.
	proofMacWords [256]uint32
)

// proofTables returns the V3 lookup tables, building them on first use.
func proofTables() ([3]uint32, [256]uint32) {
	proofTablesOnce.Do(func() {
		proofHeaderWords, proofMacWords = buildProofMaps()
	})
	return proofHeaderWords, proofMacWords
}

// powMod returns base^exp mod mod for uint32 values.
//
// mod must be non-zero; powMod panics on a zero modulus. Intermediate products
// are computed in uint64, so for every uint32 modulus they stay below 2^64 and
// the result is exact (mod == 1 yields 0). base is reduced first, so callers
// may pass any uint32 base.
func powMod(base, exp, mod uint32) uint32 {
	if mod == 0 {
		panic("powMod: zero modulus")
	}
	if mod == 1 {
		return 0
	}
	result := uint64(1)
	b := uint64(base % mod)
	m := uint64(mod)
	for exp > 0 {
		if exp&1 == 1 {
			result = result * b % m
		}
		b = b * b % m
		exp >>= 1
	}
	return uint32(result)
}

// buildProofMaps finds the alphabet words the 22-word layout needs: the header
// words that decode to 0, 1 and 5767, and one word per byte value that decodes
// to it. The search order matches the reference generator, so the first word
// found for a value is the same word the reference tools would pick.
func buildProofMaps() ([3]uint32, [256]uint32) {
	var header [3]uint32
	var mac [256]uint32
	var macFilled [256]bool
	var headerSeen [3]bool
	headerCount, macFilledCount := 0, 0

	for _, a := range []byte(proofAlphabet) {
		for _, b := range []byte(proofAlphabet) {
			for _, c := range []byte(proofAlphabet) {
				for _, d := range []byte(proofAlphabet) {
					w := uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24

					if headerCount < 3 {
						switch v := powMod(w, 0x1687, 0x7561); {
						case v == 0 && !headerSeen[0]:
							header[0] = w
							headerSeen[0] = true
							headerCount++
						case v == 1 && !headerSeen[1]:
							header[1] = w
							headerSeen[1] = true
							headerCount++
						case v == 5767 && !headerSeen[2]:
							header[2] = w
							headerSeen[2] = true
							headerCount++
						}
					}

					if macFilledCount < 256 {
						if lb := byte(w % 5767); !macFilled[lb] {
							macFilled[lb] = true
							mac[lb] = w
							macFilledCount++
						}
					}

					if headerCount == 3 && macFilledCount == 256 {
						return header, mac
					}
				}
			}
		}
	}

	panic("proof alphabet cannot encode the V3 header or MAC words")
}

// buildProof22 returns the rerand22 payload: header, device MAC, client MAC
// and the client MAC again, the MAC bytes as words that decode to them.
func buildProof22(serverMac, clientMac [6]byte) []uint32 {
	header, macWords := proofTables()
	words := make([]uint32, 0, 22)
	words = append(words, header[0], header[1], header[0], header[2])
	for _, mac := range [][6]byte{serverMac, clientMac, clientMac} {
		for _, b := range mac {
			words = append(words, macWords[b])
		}
	}
	return words
}

// buildProof34 returns the rerand34 payload: header [0, 1, 0, 9893], the raw
// device MAC, the client MAC twice and the fixed trailer.
func buildProof34(serverMac, clientMac [6]byte) []uint32 {
	words := make([]uint32, 0, 34)
	words = append(words, 0, 1, 0, 9893)
	for _, b := range serverMac {
		words = append(words, uint32(b))
	}
	for _, mac := range [][6]byte{clientMac, clientMac} {
		for _, b := range mac {
			words = append(words, uint32(b))
		}
	}
	for _, b := range proof34Trailer {
		words = append(words, uint32(b))
	}
	return words
}

// wordsToLE serialises the payload words the way SendInfo carries them.
func wordsToLE(words []uint32) []byte {
	payload := make([]byte, len(words)*4)
	for i, w := range words {
		binary.LittleEndian.PutUint32(payload[i*4:], w)
	}
	return payload
}
