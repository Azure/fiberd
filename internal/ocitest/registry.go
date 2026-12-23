// Package ocitest provides an in-memory OCI registry for integrity tests.
package ocitest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	_ "crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/Azure/fiberd/pkg/artifact"
)

type Registry struct {
	URL string

	mu      sync.Mutex
	holds   map[string]func() bool
	types   map[string]*manifestType
	timeout atomic.Bool
}

type manifestType struct {
	mediaType string
	gets      int
}

func New(t *testing.T) *Registry {
	t.Helper()
	r := &Registry{holds: map[string]func() bool{}, types: map[string]*manifestType{}}
	plain := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodHead || req.Method == http.MethodGet {
			_, ref, ok := strings.Cut(req.URL.Path, "/manifests/")
			r.mu.Lock()
			override := r.types[ref]
			var mediaType string
			if override != nil {
				if req.Method == http.MethodHead {
					mediaType = override.mediaType
				} else {
					override.gets++
					if override.gets > 1 {
						mediaType = override.mediaType
					}
				}
			}
			r.mu.Unlock()
			if ok && mediaType != "" {
				rec := httptest.NewRecorder()
				plain.ServeHTTP(rec, req)
				for key, values := range rec.Header() {
					w.Header()[key] = values
				}
				w.Header().Set("Content-Type", mediaType)
				w.WriteHeader(rec.Code)
				if req.Method == http.MethodGet {
					_, _ = w.Write(rec.Body.Bytes())
				}
				return
			}
		}
		if req.Method == http.MethodGet {
			_, ref, ok := strings.Cut(req.URL.Path, "/blobs/")
			r.mu.Lock()
			ready := r.holds[ref]
			r.mu.Unlock()
			if ok && ready != nil {
				timer := time.NewTimer(5 * time.Second)
				defer timer.Stop()
				tick := time.NewTicker(5 * time.Millisecond)
				defer tick.Stop()
				for !ready() {
					select {
					case <-req.Context().Done():
						return
					case <-timer.C:
						r.timeout.Store(true)
						http.Error(w, "fixture timed out waiting for the signed layer", http.StatusBadRequest)
						return
					case <-tick.C:
					}
				}
			}
		}
		plain.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		if r.timeout.Load() {
			t.Error("fixture timed out waiting for a signed layer before releasing the tampered blob")
		}
	})
	r.URL = srv.URL
	return r
}

// DelayBlob holds a blob until ready is true, so a tar that overwrites a
// signed layer is delivered after that layer has actually landed.
func (r *Registry) DelayBlob(digest string, ready func() bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.holds[digest] = ready
}

// OverrideManifestType changes the descriptor media type answered after the
// first GET; the content-addressed manifest body remains unchanged.
func (r *Registry) OverrideManifestType(digest, mediaType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.types[digest] = &manifestType{mediaType: mediaType}
}

func (r *Registry) repository(t *testing.T, ref string) (*remote.Repository, string) {
	t.Helper()
	repo, err := remote.NewRepository(strings.TrimPrefix(ref, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	target := repo.Reference.Reference
	repo.Reference.Reference = ""
	repo.PlainHTTP = true
	return repo, target
}

// Mutate rewrites a tagged manifest without re-signing it, publishing the
// result both at its new digest and at the original tag.
func (r *Registry) Mutate(t *testing.T, ref string, mutate func(*ocispec.Manifest)) string {
	t.Helper()
	return r.mutate(t, ref, ocispec.MediaTypeImageManifest, func(b []byte) []byte {
		var m ocispec.Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		mutate(&m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	})
}

// MutateRaw rewrites a tagged manifest, including its OCI media type and
// fields that are not in the image manifest schema.
func (r *Registry) MutateRaw(t *testing.T, ref, mediaType string, mutate func(map[string]json.RawMessage)) string {
	t.Helper()
	return r.mutate(t, ref, mediaType, func(b []byte) []byte {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		mutate(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	})
}

func (r *Registry) mutate(t *testing.T, ref, mediaType string, mutate func([]byte) []byte) string {
	t.Helper()
	repo, target := r.repository(t, ref)
	ctx := context.Background()
	desc, err := repo.Resolve(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := repo.Manifests().Fetch(ctx, desc)
	if err != nil {
		t.Fatal(err)
	}
	b, err := content.ReadAll(rc, desc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	b = mutate(b)
	desc = content.NewDescriptorFromBytes(mediaType, b)
	refs := []string{desc.Digest.String()}
	if target != "" && target != desc.Digest.String() {
		refs = append(refs, target)
	}
	for _, target := range refs {
		url := r.URL + "/v2/" + repo.Reference.Repository + "/manifests/" + target
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", mediaType)
		req.Header.Set("Docker-Content-Digest", desc.Digest.String())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("PUT manifest %s: %s %s (%v)", target, resp.Status, body, err)
		}
	}
	return desc.Digest.String()
}

// Refused checks that an error reports the manifest refusal, not an
// unrelated registry, download, or fixture failure.
func Refused(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, artifact.ErrUntrusted) {
		t.Errorf("expected a manifest refusal, got %v", err)
	}
}

// Blob pushes an unsigned blob and returns its descriptor.
func (r *Registry) Blob(t *testing.T, ref, mediaType string, b []byte) ocispec.Descriptor {
	t.Helper()
	repo, _ := r.repository(t, ref)
	desc := content.NewDescriptorFromBytes(mediaType, b)
	if err := repo.Blobs().Push(context.Background(), desc, bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	return desc
}

// Tar makes a gzip tar with a regular file and a relative symlink to it.
func Tar(t *testing.T, link, data string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	target := "sub/payload"
	for _, h := range []*tar.Header{
		{Name: "sub/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: target, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))},
		{Name: link, Typeflag: tar.TypeSymlink, Mode: 0o777, Linkname: target},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := io.WriteString(tw, data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Regular reports whether path is a regular file, not a symlink.
func Regular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}
