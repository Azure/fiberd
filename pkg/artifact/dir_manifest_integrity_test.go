package artifact_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content/file"

	"github.com/Azure/fiberd/internal/ocitest"
	"github.com/Azure/fiberd/pkg/artifact"
)

func unpackDescriptor(d ocispec.Descriptor) ocispec.Descriptor {
	d.Annotations = map[string]string{ocispec.AnnotationTitle: ".", file.AnnotationUnpack: "true"}
	return d
}

func TestOCIDirManifestEmptyPlaceholder(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	signer := genKey(t, jose.EdDSA)
	tag := reg.URL + "/r:t"
	digest, err := artifact.PushDir(ctx, t.TempDir(), tag, artifact.ArtifactTypeDelta, nil, signer)
	if err != nil {
		t.Fatal(err)
	}
	loc, found, err := artifact.Resolve(ctx, tag)
	if err != nil || !found || loc.Digest != digest || len(loc.Files) != 0 || (artifact.Keys{Signer: signer}).Verify(loc) != nil {
		t.Fatalf("empty manifest = %+v, %v, %v", loc, found, err)
	}
	dst := t.TempDir()
	if got, err := artifact.PullDir(ctx, tag, dst); err != nil || got != digest {
		t.Fatalf("PullDir = %s, %v; want %s", got, err, digest)
	}
	if files, err := os.ReadDir(dst); err != nil || len(files) != 0 {
		t.Fatalf("empty pull = %v, %v", files, err)
	}
}

func TestOCIDirManifestRefusesInvalidDescriptors(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(*ocispec.Manifest)
	}{
		{name: "config annotation", mutate: func(m *ocispec.Manifest) {
			m.Config.Annotations = map[string]string{file.AnnotationUnpack: "true"}
		}},
		{name: "config URL", mutate: func(m *ocispec.Manifest) {
			m.Config.URLs = []string{"https://example.invalid/config"}
		}},
		{name: "config data", mutate: func(m *ocispec.Manifest) { m.Config.Data = []byte("changed") }},
		{name: "config platform", mutate: func(m *ocispec.Manifest) { m.Config.Platform = &ocispec.Platform{} }},
		{name: "config artifact type", mutate: func(m *ocispec.Manifest) { m.Config.ArtifactType = "application/example" }},
		{name: "layer URL", mutate: func(m *ocispec.Manifest) {
			m.Layers[0].URLs = []string{"https://example.invalid/layer"}
		}},
		{name: "layer data", mutate: func(m *ocispec.Manifest) { m.Layers[0].Data = []byte("changed") }},
		{name: "layer platform", mutate: func(m *ocispec.Manifest) { m.Layers[0].Platform = &ocispec.Platform{} }},
		{name: "layer artifact type", mutate: func(m *ocispec.Manifest) { m.Layers[0].ArtifactType = "application/example" }},
		{name: "layer without title", mutate: func(m *ocispec.Manifest) { m.Layers[0].Annotations = nil }},
		{name: "layer with unsafe title", mutate: func(m *ocispec.Manifest) {
			m.Layers[0].Annotations[ocispec.AnnotationTitle] = "../outside"
		}},
		{name: "duplicate layer titles", mutate: func(m *ocispec.Manifest) {
			m.Layers = append(m.Layers, m.Layers[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := ocitest.New(t)
			tag := reg.URL + "/r:t"
			src := t.TempDir()
			writeFile(t, filepath.Join(src, "pages-1.img"), "signed pages")
			if _, err := artifact.PushDir(ctx, src, tag, artifact.ArtifactTypeDelta, nil, nil); err != nil {
				t.Fatal(err)
			}
			digest := reg.Mutate(t, tag, tc.mutate)
			if loc, found, err := artifact.Resolve(ctx, tag); !found || loc.Digest != digest || !errors.Is(err, artifact.ErrUntrusted) {
				t.Errorf("Resolve = %+v, %v, %v; want a refusal with digest %s", loc, found, err, digest)
			}
			dst := filepath.Join(t.TempDir(), "pulled")
			if _, err := artifact.PullDir(ctx, reg.URL+"/r@"+digest, dst); err == nil {
				t.Error("PullDir accepted an invalid descriptor")
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("invalid manifest created destination: %v", err)
			}
		})
	}
}

func TestOCIDirManifestSizeLimit(t *testing.T) {
	ctx := context.Background()
	var fetched atomic.Bool
	reg, arm := newFaultyRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if matches(r, http.MethodGet, "manifest", "") {
				fetched.Store(true)
			}
			if matches(r, http.MethodHead, "manifest", "t") {
				rec := httptest.NewRecorder()
				next.ServeHTTP(rec, r)
				for key, values := range rec.Header() {
					w.Header()[key] = values
				}
				w.Header().Set("Content-Length", strconv.Itoa(4<<20+1))
				w.WriteHeader(rec.Code)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	digest := pushDelta(t, reg)
	arm()
	loc, found, err := artifact.Resolve(ctx, reg+"/r:t")
	if !found || loc.Digest != digest || !errors.Is(err, artifact.ErrUntrusted) {
		t.Errorf("Resolve = %+v, %v, %v; want a refusal with digest %s", loc, found, err, digest)
	}
	if _, err := artifact.PullDir(ctx, reg+"/r:t", t.TempDir()); !errors.Is(err, artifact.ErrUntrusted) {
		t.Errorf("PullDir = %v, want a manifest refusal", err)
	}
	if fetched.Load() {
		t.Error("an oversized manifest was fetched")
	}
}

func TestOCIDirPullFetchesMissingConfigWithLayers(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	tag := reg.URL + "/r:t"
	src := t.TempDir()
	for _, name := range []string{"pages-1.img", "pages-2.img", "pages-3.img"} {
		writeFile(t, filepath.Join(src, name), name)
	}
	if _, err := artifact.PushDir(ctx, src, tag, artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	reg.Mutate(t, tag, func(m *ocispec.Manifest) { m.Config.Data = nil })
	dst := t.TempDir()
	reg.DelayBlob(ocispec.DescriptorEmptyJSON.Digest.String(), func() bool {
		b, err := os.ReadFile(filepath.Join(dst, "pages-3.img"))
		return err == nil && string(b) == "pages-3.img"
	})
	if _, err := artifact.PullDir(ctx, tag, dst); err != nil {
		t.Fatalf("PullDir = %v", err)
	}
}

func TestOCIDirPullSkipsInlineConfig(t *testing.T) {
	ctx := context.Background()
	var configGets atomic.Int32
	reg, arm := newFaultyRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if matches(r, http.MethodGet, "blob", ocispec.DescriptorEmptyJSON.Digest.String()) {
				configGets.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "pages-1.img"), "pages")
	if _, err := artifact.PushDir(ctx, src, reg+"/r:t", artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	arm()
	if _, err := artifact.PullDir(ctx, reg+"/r:t", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if got := configGets.Load(); got != 0 {
		t.Errorf("inline config was fetched %d times, want 0", got)
	}
}

func TestOCIDirPullCleansSuccessfulLayersAfterFailure(t *testing.T) {
	ctx := context.Background()
	dst := t.TempDir()
	var fail atomic.Bool
	fail.Store(true)
	reg, arm := newFaultyRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !matches(r, http.MethodGet, "blob", "") || !fail.Load() {
				next.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			if rec.Body.String() == "b" {
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					if b, err := os.ReadFile(filepath.Join(dst, "a.img")); err == nil && string(b) == "a" {
						http.Error(w, "injected layer failure", http.StatusBadRequest)
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				http.Error(w, "fixture did not see a.img", http.StatusBadRequest)
				return
			}
			for key, values := range rec.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		})
	})
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "a.img"), "a")
	writeFile(t, filepath.Join(src, "b.img"), "b")
	writeFile(t, filepath.Join(dst, "keep"), "local")
	if _, err := artifact.PushDir(ctx, src, reg+"/r:t", artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	arm()
	if _, err := artifact.PullDir(ctx, reg+"/r:t", dst); err == nil {
		t.Fatal("PullDir accepted a failed layer")
	}
	if _, err := os.Lstat(filepath.Join(dst, "a.img")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("successful layer survived failed pull: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "b.img")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed layer survived failed pull: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "keep")); err != nil || string(b) != "local" {
		t.Fatalf("pre-existing file = %q, %v", b, err)
	}
	fail.Store(false)
	if _, err := artifact.PullDir(ctx, reg+"/r:t", dst); err != nil {
		t.Fatalf("retry in same destination: %v", err)
	}
}

func TestOCIDirPushRefusesUnsafeNames(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "bad name"), "pages")
	for _, ref := range []string{reg.URL + "/r:t", artifact.FileScheme + filepath.Join(t.TempDir(), "r") + ":t"} {
		if _, err := artifact.PushDir(ctx, src, ref, artifact.ArtifactTypeDelta, nil, nil); !errors.Is(err, artifact.ErrEntryName) {
			t.Errorf("PushDir(%s) = %v, want ErrEntryName", ref, err)
		}
	}
}

func TestOCIDirPullPinsResolvedTag(t *testing.T) {
	ctx := context.Background()
	var tagHeads atomic.Int32
	reg, arm := newFaultyRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if matches(r, http.MethodHead, "manifest", "t") && tagHeads.Add(1) > 1 {
				other := r.Clone(r.Context())
				other.URL.Path = strings.TrimSuffix(other.URL.Path, "t") + "b"
				next.ServeHTTP(w, other)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	for _, tc := range []struct{ tag, data string }{{"t", "first"}, {"b", "second"}} {
		src := t.TempDir()
		writeFile(t, filepath.Join(src, "pages-1.img"), tc.data)
		if _, err := artifact.PushDir(ctx, src, reg+"/r:"+tc.tag, artifact.ArtifactTypeDelta, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	original, found, err := artifact.Resolve(ctx, reg+"/r:t")
	if err != nil || !found {
		t.Fatalf("original = %+v, %v, %v", original, found, err)
	}
	arm()
	dst := t.TempDir()
	got, err := artifact.PullDir(ctx, reg+"/r:t", dst)
	if err != nil || got != original.Digest {
		t.Fatalf("PullDir = %s, %v; want %s", got, err, original.Digest)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "pages-1.img")); err != nil || string(b) != "first" {
		t.Fatalf("pulled = %q, %v; want first", b, err)
	}
	if got := tagHeads.Load(); got != 1 {
		t.Errorf("pull resolved tag %d times, want only once before copying by digest", got)
	}
}

func TestOCIDirPullRefusesOverwrite(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(src, "pages-1.img"), "registry")
	writeFile(t, filepath.Join(dst, "pages-1.img"), "local")
	if _, err := artifact.PushDir(ctx, src, reg.URL+"/r:t", artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := artifact.PullDir(ctx, reg.URL+"/r:t", dst); err == nil {
		t.Error("PullDir overwrote an existing file")
	}
	if b, err := os.ReadFile(filepath.Join(dst, "pages-1.img")); err != nil || string(b) != "local" {
		t.Fatalf("existing file = %q, %v; want local", b, err)
	}
}

func TestOCIDirPullRefusesDanglingSymlink(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(src, "pages-1.img"), "registry")
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Symlink(outside, filepath.Join(dst, "pages-1.img")); err != nil {
		t.Fatal(err)
	}
	if _, err := artifact.PushDir(ctx, src, reg.URL+"/r:t", artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := artifact.PullDir(ctx, reg.URL+"/r:t", dst); !errors.Is(err, os.ErrExist) {
		t.Errorf("PullDir = %v, want an existing path error", err)
	}
	if _, err := os.Lstat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pull followed the dangling symlink: %v", err)
	}
}

func TestOCIDirPullRefusesSymlinkDestination(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "pages-1.img"), "registry")
	if _, err := artifact.PushDir(ctx, src, reg.URL+"/r:t", artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	dst := filepath.Join(t.TempDir(), "dst")
	if err := os.Symlink(outside, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := artifact.PullDir(ctx, reg.URL+"/r:t", dst); err == nil {
		t.Error("PullDir followed a symlink destination")
	}
	if files, err := os.ReadDir(outside); err != nil || len(files) != 0 {
		t.Errorf("outside destination = %v, %v", files, err)
	}
}

func TestOCIDirPullRefusesCorruptLayer(t *testing.T) {
	ctx := context.Background()
	reg, arm := newFaultyRegistry(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !matches(r, http.MethodGet, "blob", "") {
				next.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			b := rec.Body.Bytes()
			if string(b) == "registry" {
				b[len(b)-1] ^= 1
			}
			for key, values := range rec.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(b)
		})
	})
	src, dst := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(src, "pages-1.img"), "registry")
	if _, err := artifact.PushDir(ctx, src, reg+"/r:t", artifact.ArtifactTypeDelta, nil, nil); err != nil {
		t.Fatal(err)
	}
	arm()
	if _, err := artifact.PullDir(ctx, reg+"/r:t", dst); err == nil {
		t.Error("PullDir accepted a blob that no longer matches its digest")
	}
	if _, err := os.Lstat(filepath.Join(dst, "pages-1.img")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed pull left a partial file: %v", err)
	}
}

func TestOCIDirPullIgnoresReresolvedManifestType(t *testing.T) {
	ctx := context.Background()
	reg := ocitest.New(t)
	tag := reg.URL + "/r:t"
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "pages-1.img"), "signed pages")
	signer := genKey(t, jose.EdDSA)
	if _, err := artifact.PushDir(ctx, src, tag, artifact.ArtifactTypeDelta, nil, signer); err != nil {
		t.Fatal(err)
	}
	blob := reg.Blob(t, tag, "application/octet-stream", []byte("unsigned workspace"))
	blob.Annotations = map[string]string{ocispec.AnnotationTitle: "workspace.tar"}
	digest := reg.MutateRaw(t, tag, ocispec.MediaTypeImageManifest, func(m map[string]json.RawMessage) {
		var layers []ocispec.Descriptor
		if err := json.Unmarshal(m["layers"], &layers); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(append(layers, blob))
		if err != nil {
			t.Fatal(err)
		}
		m["manifests"] = b
	})
	loc, found, err := artifact.Resolve(ctx, tag)
	if err != nil || !found || (artifact.Keys{Signer: signer}).Verify(loc) != nil {
		t.Fatalf("signed manifest = %+v, %v, %v", loc, found, err)
	}
	reg.OverrideManifestType(digest, ocispec.MediaTypeImageIndex)
	dst := t.TempDir()
	if got, err := artifact.PullDir(ctx, tag, dst); err != nil || got != digest {
		t.Fatalf("PullDir = %s, %v; want %s", got, err, digest)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "pages-1.img")); err != nil || string(b) != "signed pages" {
		t.Fatalf("signed pages = %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "workspace.tar")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pull followed a hidden index entry: %v", err)
	}
}

func TestOCIDirManifestRejectsUnsignedConfigAndUnpack(t *testing.T) {
	ctx := context.Background()
	key := &artifact.SealKey{ID: "seal", Key: make([]byte, 32)}
	signer := genKey(t, jose.EdDSA)
	keys := artifact.Keys{Trust: []jose.JSONWebKey{signer.Public()}}
	sc := artifact.SealContext{Domain: "D", Session: "S", Fence: "fence", Expires: time.Now().Add(time.Hour)}
	for _, tc := range []struct {
		name, link, data string
		subject          bool
	}{
		{name: "unsigned config unpack cannot inject unsealed symlink into signed delta", link: "workspace.tar", data: "SENTINEL_UNSEALED_WORKSPACE"},
		{name: "unsigned config unpack cannot replace signed layer with symlink", link: "manifest.json", data: `{"fence":"g1/1/1","endpoint":"unix:///sentinel/forged.sock"}`},
		{name: "unsigned subject descriptor rejected", link: "device.slice", data: "SENTINEL_UNSEALED_DEVICE_SLICE", subject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := ocitest.New(t)
			tag := reg.URL + "/r:t"
			src, sealed := t.TempDir(), t.TempDir()
			writeFile(t, filepath.Join(src, "pages-1.img"), "signed pages")
			if tc.link == "manifest.json" {
				writeFile(t, filepath.Join(src, tc.link), `{"fence":"original"}`)
			}
			if err := artifact.SealDir(src, sealed, key, sc); err != nil {
				t.Fatal(err)
			}
			original, err := artifact.PushDir(ctx, sealed, tag, artifact.ArtifactTypeDelta, nil, signer)
			if err != nil {
				t.Fatal(err)
			}
			loc, found, err := artifact.Resolve(ctx, tag)
			if err != nil || !found || loc.Digest != original || keys.Verify(loc) != nil {
				t.Fatalf("original manifest = %+v, %v, %v; signature = %v", loc, found, err, keys.Verify(loc))
			}
			blob := reg.Blob(t, tag, ocispec.MediaTypeImageLayerGzip, ocitest.Tar(t, tc.link, tc.data))
			blob = unpackDescriptor(blob)
			digest := reg.Mutate(t, tag, func(m *ocispec.Manifest) {
				if tc.subject {
					m.Subject = &blob
				} else {
					m.Config = blob
				}
			})
			if digest == original {
				t.Fatal("registry mutation did not change the manifest digest")
			}
			loc, found, err = artifact.Resolve(ctx, tag)
			if err == nil {
				t.Errorf("Resolve accepted unsigned %s descriptor at %s", tc.link, loc.Digest)
				if !found || loc.Digest != digest {
					t.Fatalf("Resolve = %+v, %v; want mutated digest %s", loc, found, digest)
				}
				if err := keys.Verify(loc); err != nil {
					t.Fatalf("test did not preserve the original signature: %v", err)
				}
			} else {
				ocitest.Refused(t, err)
			}

			dst := filepath.Join(t.TempDir(), "pulled")
			reg.DelayBlob(blob.Digest.String(), func() bool {
				marker := "pages-1.img"
				if tc.link == "manifest.json" {
					marker = tc.link
				}
				return ocitest.Regular(filepath.Join(dst, marker))
			})
			if got, err := artifact.PullDir(ctx, reg.URL+"/r@"+digest, dst); err != nil {
				ocitest.Refused(t, err)
				return
			} else if got != digest {
				t.Fatalf("PullDir digest = %s, want %s", got, digest)
			}
			t.Errorf("PullDir accepted unsigned %s descriptor", tc.link)
			path := filepath.Join(dst, tc.link)
			if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				if b, err := os.ReadFile(path); err == nil {
					t.Logf("injected unsealed %s = %q", tc.link, b)
				}
			}
			if _, err := artifact.OpenDir(dst, key, sc.Domain, sc.Session, time.Now()); !errors.Is(err, artifact.ErrSealed) {
				t.Errorf("OpenDir = %v, want ErrSealed for injected %s", err, tc.link)
			}
		})
	}

	t.Run("tampered manifest media type cannot hide an unsigned tar in an index", func(t *testing.T) {
		reg := ocitest.New(t)
		tag := reg.URL + "/r:t"
		src := t.TempDir()
		writeFile(t, filepath.Join(src, "pages-1.img"), "signed pages")
		if _, err := artifact.PushDir(ctx, src, tag, artifact.ArtifactTypeDelta, nil, signer); err != nil {
			t.Fatal(err)
		}
		blob := reg.Blob(t, tag, ocispec.MediaTypeImageLayerGzip, ocitest.Tar(t, "workspace.tar", "SENTINEL_UNSEALED_INDEX"))
		blob = unpackDescriptor(blob)
		digest := reg.MutateRaw(t, tag, ocispec.MediaTypeImageIndex, func(m map[string]json.RawMessage) {
			var layers []ocispec.Descriptor
			if err := json.Unmarshal(m["layers"], &layers); err != nil {
				t.Fatal(err)
			}
			var err error
			m["mediaType"], err = json.Marshal(ocispec.MediaTypeImageIndex)
			if err != nil {
				t.Fatal(err)
			}
			m["manifests"], err = json.Marshal(append(layers, blob))
			if err != nil {
				t.Fatal(err)
			}
		})
		loc, found, err := artifact.Resolve(ctx, tag)
		if err == nil {
			t.Errorf("Resolve accepted manifest media type %s", ocispec.MediaTypeImageIndex)
			if !found || loc.Digest != digest {
				t.Fatalf("Resolve = %+v, %v; want mutated digest %s", loc, found, digest)
			}
			if err := keys.Verify(loc); err != nil {
				t.Fatalf("test did not preserve the original signature: %v", err)
			}
		} else {
			ocitest.Refused(t, err)
		}
		dst := filepath.Join(t.TempDir(), "pulled")
		reg.DelayBlob(blob.Digest.String(), func() bool { return ocitest.Regular(filepath.Join(dst, "pages-1.img")) })
		if got, err := artifact.PullDir(ctx, reg.URL+"/r@"+digest, dst); err != nil {
			ocitest.Refused(t, err)
			return
		} else if got != digest {
			t.Fatalf("PullDir digest = %s, want %s", got, digest)
		}
		t.Error("PullDir accepted unsigned tar in index manifests")
		if b, err := os.ReadFile(filepath.Join(dst, "workspace.tar")); err != nil || string(b) != "SENTINEL_UNSEALED_INDEX" {
			t.Fatalf("injected workspace.tar = %q, %v", b, err)
		}
	})

	t.Run("tampered layer annotations and mediatype rejected", func(t *testing.T) {
		reg := ocitest.New(t)
		tag := reg.URL + "/r:t"
		src := t.TempDir()
		writeFile(t, filepath.Join(src, "pages-1.img"), "signed pages")
		if _, err := artifact.PushDir(ctx, src, tag, artifact.ArtifactTypeDelta, nil, signer); err != nil {
			t.Fatal(err)
		}
		digest := reg.Mutate(t, tag, func(m *ocispec.Manifest) {
			m.Layers[0].MediaType = ocispec.MediaTypeImageLayerGzip
			m.Layers[0].Annotations[file.AnnotationUnpack] = "true"
		})
		loc, found, err := artifact.Resolve(ctx, tag)
		if err == nil {
			t.Errorf("Resolve accepted layer unpack annotation and media type %s", ocispec.MediaTypeImageLayerGzip)
			if !found || loc.Digest != digest {
				t.Fatalf("Resolve = %+v, %v; want mutated digest %s", loc, found, digest)
			}
			if err := keys.Verify(loc); err != nil {
				t.Fatalf("test did not preserve the original signature: %v", err)
			}
			t.Error("Keys.Verify accepted the original signature over the tampered layer")
		} else {
			ocitest.Refused(t, err)
		}
	})

	t.Run("open dir and open parent dir reject symlinks and subdirs", func(t *testing.T) {
		sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		for _, tc := range []struct {
			name string
			add  func(t *testing.T, dir string)
		}{
			{name: "symlink", add: func(t *testing.T, dir string) {
				outside := filepath.Join(t.TempDir(), "outside")
				writeFile(t, outside, "unsealed")
				if err := os.Symlink(outside, filepath.Join(dir, "workspace.tar")); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "subdirectory", add: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "sub", "payload"), "unsealed")
			}},
			{name: "symlink named like a log", add: func(t *testing.T, dir string) {
				if err := os.Symlink("pages-1.img", filepath.Join(dir, "ignored.log")); err != nil {
					t.Fatal(err)
				}
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, parent := range []bool{false, true} {
					name := "delta"
					if parent {
						name = "parent"
					}
					t.Run(name, func(t *testing.T) {
						src, dir := t.TempDir(), t.TempDir()
						writeFile(t, filepath.Join(src, "pages-1.img"), "signed pages")
						if parent {
							if err := artifact.SealParentDir(src, dir, key, sha); err != nil {
								t.Fatal(err)
							}
						} else if err := artifact.SealDir(src, dir, key, sc); err != nil {
							t.Fatal(err)
						}
						tc.add(t, dir)
						var err error
						if parent {
							err = artifact.OpenParentDir(dir, key, sha)
						} else {
							_, err = artifact.OpenDir(dir, key, sc.Domain, sc.Session, time.Now())
						}
						if !errors.Is(err, artifact.ErrSealed) {
							t.Errorf("open = %v, want ErrSealed for %s", err, tc.name)
						}
					})
				}
			})
		}
	})
}
