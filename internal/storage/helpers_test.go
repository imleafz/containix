package storage

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func testPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 7), G: uint8(y * 5), B: uint8((x + y) * 3), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func testJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x * 9), G: uint8(y * 11), B: uint8((x + y) * 5), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func pngChunk(typ string, data []byte) []byte {
	var out bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	out.Write(lenBuf[:])
	out.WriteString(typ)
	out.Write(data)
	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(typ))
	_, _ = crc.Write(data)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
	out.Write(crcBuf[:])
	return out.Bytes()
}

// insertPNGChunkBeforeIEND 在 IEND 前插入一个带正确 CRC 的 PNG 块。
func insertPNGChunkBeforeIEND(t *testing.T, data []byte, typ string, payload []byte) []byte {
	t.Helper()
	iendOffset := -1
	off := len(pngSignature)
	for off+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[off : off+4]))
		if string(data[off+4:off+8]) == "IEND" {
			iendOffset = off
			break
		}
		next := off + 12 + length
		if next > len(data) {
			t.Fatalf("malformed png chunk in helper")
		}
		off = next
	}
	if iendOffset < 0 {
		t.Fatalf("IEND not found")
	}
	out := make([]byte, 0, len(data)+len(payload)+12)
	out = append(out, data[:iendOffset]...)
	out = append(out, pngChunk(typ, payload)...)
	out = append(out, data[iendOffset:]...)
	return out
}

// pngHeaderOnly 构造仅含签名、IHDR 与 IEND 的 PNG，用于在完整解码前验证像素/尺寸上限。
func pngHeaderOnly(w, h int) []byte {
	var out bytes.Buffer
	out.Write(pngSignature)
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], uint32(w))
	binary.BigEndian.PutUint32(ihdr[4:8], uint32(h))
	ihdr[8] = 8 // bit depth
	ihdr[9] = 0 // color type grayscale
	ihdr[10] = 0
	ihdr[11] = 0
	ihdr[12] = 0
	out.Write(pngChunk("IHDR", ihdr))
	out.Write(pngChunk("IEND", nil))
	return out.Bytes()
}

// insertJPEGSegmentAfterSOI 在 SOI 后插入一个 APP1 段（用于验证重编码剥离元数据）。
func insertJPEGSegmentAfterSOI(t *testing.T, data []byte, payload []byte) []byte {
	t.Helper()
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xD8 {
		t.Fatalf("not a jpeg")
	}
	segLen := len(payload) + 2
	if segLen > 0xFFFF {
		t.Fatalf("segment too large")
	}
	out := make([]byte, 0, len(data)+4+len(payload))
	out = append(out, 0xFF, 0xD8, 0xFF, 0xE1, byte(segLen>>8), byte(segLen))
	out = append(out, payload...)
	out = append(out, data[2:]...)
	return out
}
