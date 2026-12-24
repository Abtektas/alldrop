package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"math/big"
	"slices"
)

// CPace turns a short code into a strong shared key. Whoever takes part, or
// listens, can test only one code per exchange. Nothing that is sent helps to
// try codes afterwards, and nothing useful can be computed in advance.
//
// This is CPACE-X25519-SHA512 of draft-irtf-cfrg-cpace, checked against the
// test vectors there. "a" is the side that starts: the member.

const (
	cpaceDSI   = "CPace255"
	cpaceBlock = 128 // bytes that SHA-512 takes at once
)

// lv puts the length before each part. All parts here are shorter than 128 bytes.
func lv(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		if len(p) > 127 {
			panic("cpace: part too long")
		}
		out = append(append(out, byte(len(p))), p...)
	}
	return out
}

// cpaceGenerator maps the code to a point that nobody knows the logarithm of.
func cpaceGenerator(code, context, session []byte) []byte {
	pad := max(0, cpaceBlock-(1+len(code))-(1+len(cpaceDSI))-1)
	h := sha512.Sum512(lv([]byte(cpaceDSI), code, make([]byte, pad), context, session))
	h[31] &= 0x7f
	return elligator2(h[:32])
}

// elligator2 maps a number to Curve25519 (RFC 9380, section 6.7.1).
func elligator2(le []byte) []byte {
	b := slices.Clone(le)
	slices.Reverse(b)
	one, a := big.NewInt(1), big.NewInt(486662)
	p := new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	mul := func(x, y *big.Int) *big.Int { z := new(big.Int).Mul(x, y); return z.Mod(z, p) }

	r := new(big.Int).SetBytes(b)
	d := mul(big.NewInt(2), mul(r, r))
	d.ModInverse(d.Add(d, one), p) // never 0, because -1/2 is not a square
	u := mul(new(big.Int).Neg(a), d)
	// u is on the curve if u³ + a·u² + u is a square; otherwise -u-a is.
	v := mul(u, new(big.Int).Add(mul(u, new(big.Int).Add(u, a)), one))
	if big.Jacobi(v, p) == -1 {
		u.Neg(u).Sub(u, a).Mod(u, p)
	}
	out := u.FillBytes(make([]byte, 32))
	slices.Reverse(out)
	return out
}

type cpaceSide struct {
	secret *ecdh.PrivateKey
	share  []byte // sent to the other side
}

func newCPace(code string, context, session []byte) (*cpaceSide, error) {
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return cpaceWith(secret, []byte(code), context, session)
}

func cpaceWith(secret *ecdh.PrivateKey, code, context, session []byte) (*cpaceSide, error) {
	share, err := x25519(secret, cpaceGenerator(code, context, session))
	return &cpaceSide{secret, share}, err
}

func x25519(secret *ecdh.PrivateKey, point []byte) ([]byte, error) {
	if len(point) != 32 {
		return nil, errors.New("cpace: bad share")
	}
	p, err := ecdh.X25519().NewPublicKey(point)
	if err != nil {
		return nil, err
	}
	return secret.ECDH(p) // refuses points that would give a known result
}

// key returns the shared key. shareA and nameA belong to the side that started;
// one of the shares is our own and theirs is the other one.
func (s *cpaceSide) key(theirs, session, shareA, nameA, shareB, nameB []byte) ([]byte, error) {
	k, err := x25519(s.secret, theirs)
	if err != nil {
		return nil, err
	}
	h := sha512.Sum512(append(lv([]byte(cpaceDSI+"_ISK"), session, k), lv(shareA, nameA, shareB, nameB)...))
	return h[:], nil
}

// pairKey is the key for adding a computer. It depends on the host's
// certificate, so that nobody in the middle can pass the exchange on.
func (s *cpaceSide) pairKey(theirs []byte, nonce string, member, host []byte) ([]byte, error) {
	return s.key(theirs, []byte(nonce), member, []byte("member"), host, []byte("host"))
}

func pairContext(print [32]byte) []byte { return append([]byte("alldrop pair "), print[:]...) }
