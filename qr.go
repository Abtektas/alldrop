package main

import (
	"errors"
	"fmt"
	"strings"
)

// A small QR encoder: byte mode, error correction level L, versions 1 to 5
// (up to 106 bytes). These versions use a single error correction block.

type qr struct {
	size       int
	dark, used [][]bool
}

var (
	qrData = []int{0, 19, 34, 55, 80, 108} // data codewords per version
	qrECC  = []int{0, 7, 10, 15, 20, 26}   // error correction codewords per version
)

func encodeQR(text string) (*qr, error) {
	version := 1
	for version <= 5 && len(text)+2 > qrData[version] {
		version++
	}
	if version > 5 {
		return nil, errors.New("text is too long for a QR code")
	}

	// Mode 0100, 8-bit length, the bytes, a 0000 terminator, then padding.
	data := []byte{0x40 | byte(len(text)>>4), byte(len(text) << 4)}
	for i := 0; i < len(text); i++ {
		data[len(data)-1] |= text[i] >> 4
		data = append(data, text[i]<<4)
	}
	for pad := byte(0xEC); len(data) < qrData[version]; pad ^= 0xEC ^ 0x11 {
		data = append(data, pad)
	}
	data = append(data, reedSolomon(data, qrECC[version])...)

	q := &qr{size: 17 + 4*version}
	for i := 0; i < q.size; i++ {
		q.dark = append(q.dark, make([]bool, q.size))
		q.used = append(q.used, make([]bool, q.size))
	}
	q.square(3, 3, 4, 3)
	q.square(q.size-4, 3, 4, 3)
	q.square(3, q.size-4, 4, 3)
	if version > 1 {
		q.square(q.size-7, q.size-7, 2, 2)
	}
	for i := 8; i < q.size-8; i++ {
		q.set(i, 6, i%2 == 0)
		q.set(6, i, i%2 == 0)
	}
	q.format()

	// Fill in the bits in the zigzag order, with mask 0.
	bit := 0
	for right := q.size - 1; right > 0; right -= 2 {
		if right == 6 {
			right--
		}
		for i := 0; i < q.size; i++ {
			y := i
			if (right+1)&2 == 0 {
				y = q.size - 1 - i
			}
			for x := right; x > right-2; x-- {
				if q.used[y][x] {
					continue
				}
				on := bit < len(data)*8 && data[bit/8]>>(7-bit%8)&1 == 1
				bit++
				q.dark[y][x] = on != ((x+y)%2 == 0)
			}
		}
	}
	return q, nil
}

func (q *qr) set(x, y int, dark bool) {
	if x >= 0 && y >= 0 && x < q.size && y < q.size {
		q.dark[y][x], q.used[y][x] = dark, true
	}
}

// square draws a finder or alignment pattern around a center point.
func (q *qr) square(cx, cy, radius, solid int) {
	for dy := -radius; dy <= radius; dy++ {
		for dx := -radius; dx <= radius; dx++ {
			d := max(dx, -dx, dy, -dy)
			q.set(cx+dx, cy+dy, d == solid || d == 0 || solid == 3 && d == 1)
		}
	}
}

// format writes the two copies of the "level L, mask 0" marker.
func (q *qr) format() {
	const bits = 0b111011111000100
	on := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i < 15; i++ {
		switch {
		case i < 6:
			q.set(8, i, on(i))
		case i < 8:
			q.set(8, i+1, on(i))
		case i == 8:
			q.set(7, 8, on(i))
		default:
			q.set(14-i, 8, on(i))
		}
		if i < 8 {
			q.set(q.size-1-i, 8, on(i))
		} else {
			q.set(8, q.size-15+i, on(i))
		}
	}
	q.set(8, q.size-8, true)
}

func gfMul(a, b byte) byte {
	var p byte
	for ; b > 0; b >>= 1 {
		if b&1 == 1 {
			p ^= a
		}
		carry := a >> 7
		a = a<<1 ^ carry*0x1D
	}
	return p
}

func reedSolomon(data []byte, n int) []byte {
	gen := make([]byte, n) // generator polynomial without its leading 1
	gen[n-1] = 1
	root := byte(1)
	for i := 0; i < n; i++ {
		for j := range gen {
			gen[j] = gfMul(gen[j], root)
			if j+1 < n {
				gen[j] ^= gen[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	rem := make([]byte, n)
	for _, b := range data {
		f := b ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for j := range rem {
			rem[j] ^= gfMul(gen[j], f)
		}
	}
	return rem
}

func (q *qr) at(x, y int) bool {
	return x >= 0 && y >= 0 && x < q.size && y < q.size && q.dark[y][x]
}

// terminal draws light modules as blocks, for the usual dark background.
func (q *qr) terminal() string {
	var b strings.Builder
	for y := -2; y < q.size+2; y += 2 {
		b.WriteString("  ")
		for x := -2; x < q.size+2; x++ {
			top, bottom := !q.at(x, y), !q.at(x, y+1) && y+1 < q.size+2
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (q *qr) svg() string {
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-4 -4 %d %[1]d" shape-rendering="crispEdges"><path fill="#fff" d="M-4-4h%[1]dv%[1]dh-%[1]dz"/><path d="`, q.size+8)
	for y := range q.dark {
		for x, dark := range q.dark[y] {
			if dark {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x, y)
			}
		}
	}
	return b.String() + `"/></svg>`
}
