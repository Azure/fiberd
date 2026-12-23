//go:build linux

package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content/file"

	"github.com/Azure/fiberd/internal/ocitest"
	"github.com/Azure/fiberd/pkg/artifact"
	"github.com/Azure/fiberd/pkg/core"
)

func TestHostClaimDeltaRejectsTamperedOCIConfig(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, link, data string
	}{
		{name: "inject unsealed workspace tar via unsigned config", link: "workspace.tar", data: "SENTINEL_INJECTED_WORKSPACE_TAR"},
		{name: "replace signed manifest json via unsigned config", link: "manifest.json", data: `{"fence":"g1/1/1","endpoint":"unix:///sentinel/forged.sock","generation":999,"delta":false}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := ocitest.New(t)
			keyA, keyB := signingKey(t, "home-a"), signingKey(t, "home-b")
			seal := &artifact.SealKey{ID: "seal", Key: make([]byte, 32)}
			platform := artifact.Platform{Arch: "arm64", Kernel: "6.10.0", Libc: "glibc 2.40", Backend: "fake"}
			a := mobilityHome(t, "home-a", newCodecBackend(core.TierCheckpoint), artifact.Keys{Signer: keyA, Seal: seal}, platform, reg.URL)
			b := mobilityHome(t, "home-b", newCodecBackend(core.TierCheckpoint),
				artifact.Keys{Signer: keyB, Trust: []jose.JSONWebKey{keyA.Public()}, Seal: seal}, platform, reg.URL)
			g := core.Grant{UID: "g1", Tenant: "acme", TemplateDigest: "sha256:tmpl"}
			sha := shaOf("template pages")
			if err := writeParentDir(filepath.Join(a.parentsDir(), sha), "template pages"); err != nil {
				t.Fatal(err)
			}
			delta := filepath.Join(a.cfg.DeltaDir, "g1", "1-1")
			parkedDelta(t, delta, manifest{Fence: "g1/1/1", GrantUID: "g1", Endpoint: "unix:///run/g1/1-1.sock",
				Template: g.TemplateDigest, Backend: "fake", Generation: 3, WBytes: 7, Delta: true, Parent: sha,
				ParkedAt: time.Now().UTC().Format(time.RFC3339Nano)}, sha)
			remote, err := a.PublishDelta(ctx, delta, g, "S")
			if err != nil {
				t.Fatal(err)
			}
			tag := strings.SplitN(remote, "@", 2)[0]
			rd, found, err := b.FindDelta(ctx, g, "S")
			if err != nil || !found || rd.Home != "home-a" || rd.Handle != strings.SplitN(remote, "@", 2)[1] {
				t.Fatalf("original FindDelta = %+v, %v, %v", rd, found, err)
			}
			blob := reg.Blob(t, tag, ocispec.MediaTypeImageLayerGzip, ocitest.Tar(t, tc.link, tc.data))
			blob.Annotations = map[string]string{ocispec.AnnotationTitle: ".", file.AnnotationUnpack: "true"}
			digest := reg.Mutate(t, tag, func(m *ocispec.Manifest) { m.Config = blob })
			if digest == rd.Handle {
				t.Fatal("registry mutation did not change the manifest digest")
			}
			rd, found, err = b.FindDelta(ctx, g, "S")
			if err == nil {
				t.Errorf("FindDelta accepted unsigned config at %s", rd.Handle)
			} else {
				ocitest.Refused(t, err)
				var miss *core.RemoteMiss
				if !found || rd != (core.RemoteDelta{}) || !errors.As(err, &miss) || !errors.Is(err, artifact.ErrUntrusted) {
					t.Errorf("FindDelta = %+v, %v, %v; want a remote miss without a handle", rd, found, err)
				}
			}

			// Pass the known handle independently so ClaimDelta is exercised
			// even when FindDelta refuses the manifest.
			rd = core.RemoteDelta{WBytes: 7, Home: "home-a", Handle: digest}
			reg.DelayBlob(blob.Digest.String(), func() bool {
				dirs, _ := filepath.Glob(filepath.Join(b.cfg.DeltaDir, "g1", "claimed-*"))
				for _, dir := range dirs {
					if ocitest.Regular(filepath.Join(dir, "manifest.json")) {
						return true
					}
				}
				return false
			})
			dst, err := b.ClaimDelta(ctx, g, "S", rd)
			if err != nil {
				ocitest.Refused(t, err)
				if dst != "" {
					t.Errorf("refused claim returned a destination %q", dst)
				}
				if dirs, _ := filepath.Glob(filepath.Join(b.cfg.DeltaDir, "g1", "claimed-*")); len(dirs) != 0 {
					t.Errorf("refused claim left %v", dirs)
				}
				return
			}
			t.Errorf("ClaimDelta accepted unsigned config at %s", digest)
			path := filepath.Join(dst, tc.link)
			fi, err := os.Lstat(path)
			if err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("%s = %v, %v; want an unsealed symlink", tc.link, fi, err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != tc.data {
				t.Fatalf("injected %s = %q, %v; want %q", tc.link, data, err, tc.data)
			}
			if tc.link == "manifest.json" {
				var m manifest
				if err := readJSON(path, &m); err != nil || m.Endpoint != "unix:///sentinel/forged.sock" || m.Generation != 999 || m.Delta {
					t.Fatalf("claimed forged manifest = %+v, %v", m, err)
				}
			}
			t.Logf("ClaimDelta exposed unsealed %s = %q", tc.link, data)
		})
	}
}

func TestHostInvalidDeltaManifestDoesNotKeepOwnership(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		remove bool
	}{
		{name: "retire a replaced tag without deleting it"},
		{name: "refuse to discard the invalid tag even by its known digest", remove: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := ocitest.New(t)
			key := signingKey(t, "home-a")
			seal := &artifact.SealKey{ID: "seal", Key: make([]byte, 32)}
			platform := artifact.Platform{Arch: "arm64", Kernel: "6.10.0", Libc: "glibc 2.40", Backend: "fake"}
			a := mobilityHome(t, "home-a", newCodecBackend(core.TierCheckpoint), artifact.Keys{Signer: key, Seal: seal}, platform, reg.URL)
			g := core.Grant{UID: "g1", Tenant: "acme", TemplateDigest: "sha256:tmpl"}
			sha := shaOf("template pages")
			if err := writeParentDir(filepath.Join(a.parentsDir(), sha), "template pages"); err != nil {
				t.Fatal(err)
			}
			delta := filepath.Join(a.cfg.DeltaDir, "g1", "1-1")
			parkedDelta(t, delta, manifest{Fence: "g1/1/1", GrantUID: "g1", Endpoint: "unix:///run/g1/1-1.sock",
				Template: g.TemplateDigest, Backend: "fake", Generation: 3, WBytes: 7, Delta: true, Parent: sha,
				ParkedAt: time.Now().UTC().Format(time.RFC3339Nano)}, sha)
			remote, err := a.PublishDelta(ctx, delta, g, "S")
			if err != nil {
				t.Fatal(err)
			}
			tag := strings.SplitN(remote, "@", 2)[0]
			original := strings.SplitN(remote, "@", 2)[1]
			digest := reg.Mutate(t, tag, func(m *ocispec.Manifest) { m.Layers[0].MediaType = ocispec.MediaTypeImageLayerGzip })
			if digest == original {
				t.Fatal("registry mutation did not change the manifest digest")
			}
			if a.Owned(ctx, delta) {
				t.Error("publisher still owns a delta whose tag points at a different invalid digest")
			}
			if tc.remove {
				if got, removed, err := a.DeleteDelta(ctx, g, "S", digest); !errors.Is(err, artifact.ErrManifest) || removed || got != "" {
					t.Fatalf("DeleteDelta = %s, %v, %v", got, removed, err)
				}
			} else {
				if err := a.RetireDelta(ctx, delta); err != nil {
					t.Fatalf("RetireDelta: %v", err)
				}
				if _, err := os.Stat(filepath.Join(delta, remoteFile)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("publish record survived retirement: %v", err)
				}
			}
			if loc, found, err := artifact.Resolve(ctx, tag); !found || loc.Digest != digest || !errors.Is(err, artifact.ErrManifest) {
				t.Errorf("invalid tag changed: digest=%s, found=%v, err=%v", loc.Digest, found, err)
			}
		})
	}
}
