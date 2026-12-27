package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/jpeg"
	"image/png"
	"io"
)

// 上传与图片像素上限（安全基线 §7.2）。
const (
	MaxAvatarBytes          int64 = 1 << 20   // 1 MiB
	MaxLogoBytes            int64 = 512 << 10 // 512 KiB
	MaxLoginBackgroundBytes int64 = 2 << 20   // 2 MiB

	MaxAvatarSide                  = 1024
	MaxAvatarPixels          int64 = 1_048_576
	MaxLogoSide                    = 2048
	MaxLogoPixels            int64 = 4_194_304
	MaxLoginBackgroundSide         = 8192
	MaxLoginBackgroundPixels int64 = 40_960_000

	// DefaultImageDecodeConcurrency 是同时进行图像完整解码/重编码的默认并发上限。
	DefaultImageDecodeConcurrency = 4
)

// ImageFormat 是经魔数识别后的允许图片格式。
type ImageFormat string

const (
	ImagePNG  ImageFormat = "png"
	ImageJPEG ImageFormat = "jpeg"
)

// Extension 返回服务端选定的小写扩展名（不含点）。
func (f ImageFormat) Extension() string {
	if f == ImagePNG {
		return "png"
	}
	if f == ImageJPEG {
		return "jpg"
	}
	return ""
}

// ContentType 返回服务端记录的 MIME 类型。
func (f ImageFormat) ContentType() string {
	switch f {
	case ImagePNG:
		return "image/png"
	case ImageJPEG:
		return "image/jpeg"
	default:
		return ""
	}
}

var pngSignature = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}

// ImageLimits 描述某类图片上传的体积、单边与总像素上限。
type ImageLimits struct {
	MaxBytes  int64
	MaxSide   int
	MaxPixels int64
}

// ImageLimitsFor 返回头像/Logo/登录背景的上传上限；其他类别返回 false。
func ImageLimitsFor(kind Kind) (ImageLimits, bool) {
	switch kind {
	case KindAvatar:
		return ImageLimits{MaxBytes: MaxAvatarBytes, MaxSide: MaxAvatarSide, MaxPixels: MaxAvatarPixels}, true
	case KindBranding:
		return ImageLimits{MaxBytes: MaxLogoBytes, MaxSide: MaxLogoSide, MaxPixels: MaxLogoPixels}, true
	case KindLoginBackground:
		return ImageLimits{MaxBytes: MaxLoginBackgroundBytes, MaxSide: MaxLoginBackgroundSide, MaxPixels: MaxLoginBackgroundPixels}, true
	default:
		return ImageLimits{}, false
	}
}

// ValidatedImage 是通过全部类型/体积/像素/解码/重编码校验后的可存储结果。
type ValidatedImage struct {
	Data        []byte
	Format      ImageFormat
	Extension   string
	ContentType string
	Width       int
	Height      int
	Size        int64
}

// DetectImageFormat 仅按魔数识别 PNG/JPEG；空数据视为无效图像，其他格式视为不支持。
func DetectImageFormat(data []byte) (ImageFormat, error) {
	if len(data) == 0 {
		return "", ErrInvalidImage
	}
	if bytes.HasPrefix(data, pngSignature) {
		return ImagePNG, nil
	}
	if len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
		return ImageJPEG, nil
	}
	return "", ErrUnsupportedImage
}

func imageMatchesExtension(data []byte, ext string) bool {
	switch ext {
	case "png":
		return bytes.HasPrefix(data, pngSignature)
	case "jpg":
		return len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF
	default:
		return true
	}
}

// ImageValidator 以信号量限制并发图像解码/重编码数量并复用安全基线校验规则。
type ImageValidator struct {
	sem chan struct{}
}

// NewImageValidator 构造并发受限的校验器；maxConcurrent <= 0 时使用默认值。
func NewImageValidator(maxConcurrent int) *ImageValidator {
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultImageDecodeConcurrency
	}
	return &ImageValidator{sem: make(chan struct{}, maxConcurrent)}
}

var defaultImageValidator = NewImageValidator(DefaultImageDecodeConcurrency)

// ValidateImage 使用默认并发限制校验图片。
func ValidateImage(ctx context.Context, kind Kind, r io.Reader) (ValidatedImage, error) {
	return defaultImageValidator.Validate(ctx, kind, r)
}

// ValidateImageBytes 是 ValidateImage 的字节切片便捷形式。
func ValidateImageBytes(ctx context.Context, kind Kind, data []byte) (ValidatedImage, error) {
	return defaultImageValidator.Validate(ctx, kind, bytes.NewReader(data))
}

// Validate 执行有界读取（<= 类别上限）→ 魔数识别 → APNG/动画拒绝 → DecodeConfig
// 像素/尺寸上限检查 → 完整解码 → 原格式重编码剥离元数据；失败均返回对应哨兵错误。
func (v *ImageValidator) Validate(ctx context.Context, kind Kind, r io.Reader) (ValidatedImage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if v == nil || v.sem == nil || r == nil {
		return ValidatedImage{}, ErrInvalidArgument
	}
	limits, ok := ImageLimitsFor(kind)
	if !ok {
		return ValidatedImage{}, ErrUnsupportedImage
	}
	if err := ctx.Err(); err != nil {
		return ValidatedImage{}, err
	}
	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	case <-ctx.Done():
		return ValidatedImage{}, ctx.Err()
	}
	data, err := ReadBounded(ctx, r, limits.MaxBytes)
	if err != nil {
		return ValidatedImage{}, err
	}
	return validateImageData(ctx, limits, data)
}

func validateImageData(ctx context.Context, limits ImageLimits, data []byte) (ValidatedImage, error) {
	if err := ctx.Err(); err != nil {
		return ValidatedImage{}, err
	}
	if len(data) == 0 {
		return ValidatedImage{}, ErrInvalidImage
	}
	format, err := DetectImageFormat(data)
	if err != nil {
		return ValidatedImage{}, err
	}
	var img image.Image
	switch format {
	case ImagePNG:
		if err := scanPNGChunks(data); err != nil {
			return ValidatedImage{}, err
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return ValidatedImage{}, ErrInvalidImage
		}
		if err := checkImageDimensions(limits, cfg.Width, cfg.Height); err != nil {
			return ValidatedImage{}, err
		}
		if err := ctx.Err(); err != nil {
			return ValidatedImage{}, err
		}
		img, err = png.Decode(bytes.NewReader(data))
		if err != nil {
			return ValidatedImage{}, ErrInvalidImage
		}
	case ImageJPEG:
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return ValidatedImage{}, ErrInvalidImage
		}
		if err := checkImageDimensions(limits, cfg.Width, cfg.Height); err != nil {
			return ValidatedImage{}, err
		}
		if err := ctx.Err(); err != nil {
			return ValidatedImage{}, err
		}
		img, err = jpeg.Decode(bytes.NewReader(data))
		if err != nil {
			return ValidatedImage{}, ErrInvalidImage
		}
	default:
		return ValidatedImage{}, ErrUnsupportedImage
	}
	bounds := img.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if err := checkImageDimensions(limits, width, height); err != nil {
		return ValidatedImage{}, err
	}
	if err := ctx.Err(); err != nil {
		return ValidatedImage{}, err
	}
	out, err := encodeNormalized(format, img, limits.MaxBytes)
	if err != nil {
		return ValidatedImage{}, err
	}
	return ValidatedImage{
		Data:        out,
		Format:      format,
		Extension:   format.Extension(),
		ContentType: format.ContentType(),
		Width:       width,
		Height:      height,
		Size:        int64(len(out)),
	}, nil
}

func checkImageDimensions(limits ImageLimits, width, height int) error {
	if width <= 0 || height <= 0 {
		return ErrInvalidImage
	}
	if width > limits.MaxSide || height > limits.MaxSide {
		return ErrImageDimensions
	}
	if int64(width)*int64(height) > limits.MaxPixels {
		return ErrImageDimensions
	}
	return nil
}

// scanPNGChunks 遍历 PNG 块并拒绝 APNG 动画控制块（acTL/fcTL/fdAT）。
func scanPNGChunks(data []byte) error {
	if len(data) < len(pngSignature) || !bytes.HasPrefix(data, pngSignature) {
		return ErrInvalidImage
	}
	off := len(pngSignature)
	for off < len(data) {
		if len(data)-off < 12 {
			return ErrInvalidImage
		}
		length := binary.BigEndian.Uint32(data[off : off+4])
		chunkType := string(data[off+4 : off+8])
		switch chunkType {
		case "acTL", "fcTL", "fdAT":
			return ErrAnimatedImage
		}
		next := uint64(off) + 12 + uint64(length)
		if next > uint64(len(data)) {
			return ErrInvalidImage
		}
		off = int(next)
		if chunkType == "IEND" {
			return nil
		}
	}
	return ErrInvalidImage
}

func encodeNormalized(format ImageFormat, img image.Image, maxBytes int64) ([]byte, error) {
	switch format {
	case ImagePNG:
		var buf bytes.Buffer
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(&buf, img); err != nil {
			return nil, ErrInvalidImage
		}
		if int64(buf.Len()) > maxBytes {
			return nil, ErrTooLarge
		}
		return buf.Bytes(), nil
	case ImageJPEG:
		for _, quality := range []int{85, 70, 55, 40} {
			var buf bytes.Buffer
			if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
				return nil, ErrInvalidImage
			}
			if int64(buf.Len()) <= maxBytes {
				return buf.Bytes(), nil
			}
		}
		return nil, ErrTooLarge
	default:
		return nil, ErrUnsupportedImage
	}
}
