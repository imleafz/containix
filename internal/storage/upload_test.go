package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestImageLimitsConstants(t *testing.T) {
	if MaxAvatarBytes != 1048576 || MaxLogoBytes != 524288 || MaxLoginBackgroundBytes != 2097152 {
		t.Fatalf("size limits = %d %d %d", MaxAvatarBytes, MaxLogoBytes, MaxLoginBackgroundBytes)
	}
	want := map[Kind]ImageLimits{
		KindAvatar:          {MaxBytes: 1 << 20, MaxSide: 1024, MaxPixels: 1048576},
		KindBranding:        {MaxBytes: 512 << 10, MaxSide: 2048, MaxPixels: 4194304},
		KindLoginBackground: {MaxBytes: 2 << 20, MaxSide: 8192, MaxPixels: 40960000},
	}
	for kind, expected := range want {
		got, ok := ImageLimitsFor(kind)
		if !ok || got != expected {
			t.Fatalf("ImageLimitsFor(%s) = %+v, %v; want %+v", kind, got, ok, expected)
		}
	}
	if _, ok := ImageLimitsFor(KindAuditExport); ok {
		t.Fatal("audit export must not have image limits")
	}
}

func TestValidateImagePNGAndJPEG(t *testing.T) {
	ctx := context.Background()
	pngData := testPNG(t, 64, 48)
	v, err := ValidateImageBytes(ctx, KindAvatar, pngData)
	if err != nil {
		t.Fatalf("validate png: %v", err)
	}
	if v.Format != ImagePNG || v.Extension != "png" || v.ContentType != "image/png" ||
		v.Width != 64 || v.Height != 48 || v.Size != int64(len(v.Data)) || len(v.Data) == 0 {
		t.Fatalf("unexpected validated png: %+v", v)
	}
	if !bytes.HasPrefix(v.Data, pngSignature) {
		t.Fatal("re-encoded png missing signature")
	}
	jpegData := testJPEG(t, 40, 30)
	v, err = ValidateImageBytes(ctx, KindBranding, jpegData)
	if err != nil {
		t.Fatalf("validate jpeg: %v", err)
	}
	if v.Format != ImageJPEG || v.Extension != "jpg" || v.ContentType != "image/jpeg" ||
		v.Width != 40 || v.Height != 30 || !bytes.HasPrefix(v.Data, []byte{0xFF, 0xD8, 0xFF}) {
		t.Fatalf("unexpected validated jpeg: %+v", v)
	}
}

func TestValidateImageRejectsTypesAndMalformed(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"empty", nil, ErrInvalidImage},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), ErrUnsupportedImage},
		{"gif", []byte("GIF89a\x01\x00\x01\x00"), ErrUnsupportedImage},
		{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), ErrUnsupportedImage},
		{"random", []byte("not an image"), ErrUnsupportedImage},
		{"truncated png", testPNG(t, 8, 8)[:12], ErrInvalidImage},
		{"truncated jpeg", testJPEG(t, 8, 8)[:20], ErrInvalidImage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateImageBytes(ctx, KindAvatar, tc.data); !errors.Is(err, tc.want) {
				t.Fatalf("ValidateImageBytes = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestValidateImageRejectsAnimatedPNG(t *testing.T) {
	data := insertPNGChunkBeforeIEND(t, testPNG(t, 8, 8), "acTL", []byte{0, 0, 0, 1, 0, 0, 0, 0})
	if _, err := ValidateImageBytes(context.Background(), KindAvatar, data); !errors.Is(err, ErrAnimatedImage) {
		t.Fatalf("APNG accepted: %v", err)
	}
	// fcTL/fdAT 也作为纵深防御拒绝。
	data = insertPNGChunkBeforeIEND(t, testPNG(t, 8, 8), "fcTL", make([]byte, 26))
	if _, err := ValidateImageBytes(context.Background(), KindAvatar, data); !errors.Is(err, ErrAnimatedImage) {
		t.Fatalf("PNG with fcTL accepted: %v", err)
	}
}

func TestValidateImageDimensionLimits(t *testing.T) {
	ctx := context.Background()
	// 单边超限（头像 >1024）：DecodeConfig 阶段拒绝。
	if _, err := ValidateImageBytes(ctx, KindAvatar, pngHeaderOnly(MaxAvatarSide+1, 1)); !errors.Is(err, ErrImageDimensions) {
		t.Fatalf("avatar side limit: %v", err)
	}
	if _, err := ValidateImageBytes(ctx, KindBranding, pngHeaderOnly(1, MaxLogoSide+1)); !errors.Is(err, ErrImageDimensions) {
		t.Fatalf("logo side limit: %v", err)
	}
	// 总像素超限（单边合法）：登录背景 6400x6401 > 40,960,000。
	if _, err := ValidateImageBytes(ctx, KindLoginBackground, pngHeaderOnly(6400, 6401)); !errors.Is(err, ErrImageDimensions) {
		t.Fatalf("background pixel limit: %v", err)
	}
	// 边界刚好通过尺寸检查，但因缺少 IDAT 在完整解码失败（不是 ErrImageDimensions）。
	if _, err := ValidateImageBytes(ctx, KindLoginBackground, pngHeaderOnly(8192, 5000)); errors.Is(err, ErrImageDimensions) || !errors.Is(err, ErrInvalidImage) {
		t.Fatalf("boundary dimensions = %v, want non-dimension invalid image", err)
	}
	limits := ImageLimits{MaxSide: 10, MaxPixels: 50}
	if err := checkImageDimensions(limits, 10, 5); err != nil {
		t.Fatalf("exact pixel boundary rejected: %v", err)
	}
	if !errors.Is(checkImageDimensions(limits, 10, 6), ErrImageDimensions) {
		t.Fatal("pixel boundary exceeded not rejected")
	}
	if !errors.Is(checkImageDimensions(limits, 0, 1), ErrInvalidImage) {
		t.Fatal("zero dimension not rejected")
	}
}

func TestValidateImageStripsMetadata(t *testing.T) {
	ctx := context.Background()
	secret := []byte("secret-metadata-marker")
	pngIn := insertPNGChunkBeforeIEND(t, testPNG(t, 16, 16), "tEXt", append([]byte("Comment\x00"), secret...))
	v, err := ValidateImageBytes(ctx, KindAvatar, pngIn)
	if err != nil {
		t.Fatalf("png with tEXt rejected: %v", err)
	}
	if bytes.Contains(v.Data, secret) || bytes.Contains(v.Data, []byte("tEXt")) {
		t.Fatal("png re-encode did not strip metadata chunk")
	}
	jpegIn := insertJPEGSegmentAfterSOI(t, testJPEG(t, 16, 16), append([]byte("Exif\x00\x00"), secret...))
	v, err = ValidateImageBytes(ctx, KindAvatar, jpegIn)
	if err != nil {
		t.Fatalf("jpeg with APP1 rejected: %v", err)
	}
	if bytes.Contains(v.Data, secret) || bytes.Contains(v.Data, []byte("Exif")) {
		t.Fatal("jpeg re-encode did not strip metadata segment")
	}
}

func TestReadBoundedAndDeclaredSize(t *testing.T) {
	ctx := context.Background()
	if err := CheckDeclaredSize(-1, 10); err != nil {
		t.Fatalf("unknown length rejected: %v", err)
	}
	if err := CheckDeclaredSize(10, 10); err != nil {
		t.Fatalf("exact declared length rejected: %v", err)
	}
	if err := CheckDeclaredSize(11, 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized declared length = %v", err)
	}
	if err := CheckDeclaredSize(1, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("non-positive limit = %v", err)
	}
	if err := CheckDeclaredSize(-2, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("content length below -1 = %v, want ErrInvalidArgument", err)
	}
	got, err := ReadBounded(ctx, bytes.NewReader([]byte("12345")), 5)
	if err != nil || string(got) != "12345" {
		t.Fatalf("ReadBounded exact = %q, %v", got, err)
	}
	if _, err := ReadBounded(ctx, bytes.NewReader([]byte("123456")), 5); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("ReadBounded over = %v", err)
	}
	if _, err := ReadBounded(ctx, nil, 5); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ReadBounded nil reader = %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ReadBounded(cctx, bytes.NewReader([]byte("x")), 5); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadBounded canceled = %v", err)
	}
}

type blockingReader struct {
	data    []byte
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.started)
		<-b.release
	})
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func TestImageValidatorConcurrencyLimitAndContext(t *testing.T) {
	data := testPNG(t, 8, 8)
	validator := NewImageValidator(2)
	ctx := context.Background()
	release := make(chan struct{})
	readers := []*blockingReader{
		{data: append([]byte(nil), data...), started: make(chan struct{}), release: release},
		{data: append([]byte(nil), data...), started: make(chan struct{}), release: release},
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(r *blockingReader) {
			defer wg.Done()
			if _, err := validator.Validate(ctx, KindAvatar, r); err != nil {
				t.Errorf("blocking validate: %v", err)
				return
			}
			successes.Add(1)
		}(readers[i])
	}
	// 等两个并发槽都进入读取阶段（Read 被调用才说明已获得信号量）。
	for _, r := range readers {
		select {
		case <-r.started:
		case <-time.After(2 * time.Second):
			t.Fatal("validator did not start both concurrent reads")
		}
	}
	// 第三个请求在等待信号量时被上下文取消。
	cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := validator.Validate(cctx, KindAvatar, bytes.NewReader(data)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("third validate = %v, want deadline exceeded", err)
	}
	close(release)
	wg.Wait()
	if successes.Load() != 2 {
		t.Fatalf("successes = %d", successes.Load())
	}
}

func TestValidateImageOversizedInput(t *testing.T) {
	// 头像上限 1 MiB：魔数正确但声明超过上限的输入必须在读取阶段返回 ErrTooLarge。
	big := bytes.Repeat([]byte("A"), int(MaxAvatarBytes)+1)
	if _, err := ValidateImageBytes(context.Background(), KindAvatar, big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized avatar = %v", err)
	}
	// Logo 512 KiB 与登录背景 2 MiB 同样受各自上限约束。
	if _, err := ValidateImageBytes(context.Background(), KindBranding, bytes.Repeat([]byte("A"), int(MaxLogoBytes)+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized logo = %v", err)
	}
	if _, err := ValidateImageBytes(context.Background(), KindLoginBackground, bytes.Repeat([]byte("A"), int(MaxLoginBackgroundBytes)+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized background = %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ValidateImage(cctx, KindAvatar, bytes.NewReader(testPNG(t, 8, 8))); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled validate = %v", err)
	}
}
