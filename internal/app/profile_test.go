package app_test

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/identity"
)

func appTestAvatarPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 7), G: uint8(y * 3), B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestAppWithStoreWiresProfileAvatarStorage(t *testing.T) {
	cfg, _ := sqliteAppConfig(t, nil)
	st := openAppStore(t, cfg)
	a, err := app.NewWithStore(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, appTestOptions()...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("NewWithStore: %v", err)
	}
	if a.Identity() == nil {
		t.Fatal("App.Identity() nil")
	}
	if err := a.Start(); err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("Start: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(runCtx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-waitCh:
			if err != nil {
				t.Errorf("app wait: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("app did not shut down in time")
		}
	})

	svc := a.Identity()
	ctx := context.Background()
	reg, appErr := svc.Register(ctx, identity.RegisterInput{
		Email: "avatar@app.example.com", Password: "correct horse battery staple", DisplayName: "Avatar",
	})
	if appErr != nil {
		t.Fatalf("Register: %v", appErr)
	}
	updated, appErr := svc.UpdateAvatar(ctx, reg.User.ID, appTestAvatarPNG(t, 12, 12))
	if appErr != nil || updated.AvatarKey == nil || updated.AvatarURL == nil {
		t.Fatalf("UpdateAvatar via composition root = %+v err=%v", updated, appErr)
	}
	file, appErr := svc.ReadAvatar(ctx, reg.User.ID, strings.TrimPrefix(*updated.AvatarURL, "/files/avatars/"))
	if appErr != nil || file.ContentType != "image/png" || len(file.Data) == 0 {
		t.Fatalf("ReadAvatar via composition root = %+v err=%v", file, appErr)
	}
	deleted, appErr := svc.DeleteAvatar(ctx, reg.User.ID, nil)
	if appErr != nil || deleted.AvatarKey != nil {
		t.Fatalf("DeleteAvatar via composition root = %+v err=%v", deleted, appErr)
	}
}
