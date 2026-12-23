package artifact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/file"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/errcode"
)

// Directory artifacts: a flat directory of files pushed as one manifest
// with a titled layer per file. Parked deltas and zygote parent
// checkpoints travel this way; the manifest annotations carry what a
// home needs to decide before it pulls (size, parent hash, origin).
// A reference starting with file:// names a directory tree instead of a
// registry (see fileregistry.go); every function here takes either.

const (
	ArtifactTypeDelta   = "application/vnd.fiberd.delta.v1"
	ArtifactTypeParent  = "application/vnd.fiberd.parent.v1"
	mediaTypeFile       = "application/vnd.fiberd.file.v1"
	maxDirManifestBytes = 4 << 20

	AnnotationWBytes  = "io.fiberd.w_bytes"
	AnnotationParent  = "io.fiberd.parent_sha256"
	AnnotationHome    = "io.fiberd.home"
	AnnotationFence   = "io.fiberd.fence"
	AnnotationGrant   = "io.fiberd.grant_uid"
	AnnotationSession = "io.fiberd.session"
	// AnnotationGeneration is the parked fiber's generation, so a home
	// that claims the delta resumes it as the next one of its lineage.
	AnnotationGeneration = "io.fiberd.generation"
)

// PushDir uploads every regular file in dir (logs excluded) as the
// artifact at ref, with the annotations on the manifest. It signs with
// signer when that is set, and returns the manifest digest.
func PushDir(ctx context.Context, dir, ref, artifactType string, annotations map[string]string, signer *jose.JSONWebKey) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if IsFileRef(ref) {
		return filePushDir(dir, ref, artifactType, annotations, signer)
	}
	fs, err := file.New(dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = fs.Close() }()
	names, err := pushableNames(dir)
	if err != nil {
		return "", err
	}
	var layers []ocispec.Descriptor
	for _, n := range names {
		if err := checkEntryName(n); err != nil {
			return "", fmt.Errorf("artifact: push %s: %w", ref, err)
		}
		d, err := fs.Add(ctx, n, mediaTypeFile, n)
		if err != nil {
			return "", err
		}
		layers = append(layers, d)
	}
	// PackManifest adds a created annotation when there is none. Set it
	// first so the signature covers the manifest as pushed.
	if annotations[ocispec.AnnotationCreated] == "" {
		annotations = maps.Clone(annotations)
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[ocispec.AnnotationCreated] = time.Now().UTC().Format(time.RFC3339)
	}
	if annotations, err = signed(signer, artifactType, annotations, layerFiles(layers)); err != nil {
		return "", err
	}
	desc, err := oras.PackManifest(ctx, fs, oras.PackManifestVersion1_1, artifactType,
		oras.PackManifestOptions{Layers: layers, ManifestAnnotations: annotations})
	if err != nil {
		return "", err
	}
	repo, tag, err := repository(ref)
	if err != nil {
		return "", err
	}
	if tag == "" {
		tag = desc.Digest.String()
	}
	if err := fs.Tag(ctx, desc, tag); err != nil {
		return "", err
	}
	if _, err := oras.Copy(ctx, fs, tag, repo, tag, oras.DefaultCopyOptions); err != nil {
		return "", fmt.Errorf("artifact: push %s: %w", ref, refusal(err))
	}
	return desc.Digest.String(), nil
}

// Located describes an artifact found in a registry without pulling it.
type Located struct {
	Digest       string
	ArtifactType string
	Annotations  map[string]string
	Files        []File
}

func isEmptyJSONDescriptor(d ocispec.Descriptor) bool {
	return d.MediaType == ocispec.MediaTypeEmptyJSON &&
		d.Digest == ocispec.DescriptorEmptyJSON.Digest &&
		d.Size == ocispec.DescriptorEmptyJSON.Size &&
		len(d.Annotations) == 0 && len(d.URLs) == 0 &&
		(len(d.Data) == 0 || bytes.Equal(d.Data, ocispec.DescriptorEmptyJSON.Data)) &&
		d.Platform == nil && d.ArtifactType == ""
}

func validateDirManifestDescriptor(desc ocispec.Descriptor) error {
	if desc.MediaType != "" && desc.MediaType != ocispec.MediaTypeImageManifest {
		return fmt.Errorf("%w: unexpected manifest descriptor media type %q", ErrManifest, desc.MediaType)
	}
	if desc.Size > maxDirManifestBytes {
		return fmt.Errorf("%w: size %d exceeds %d bytes", ErrManifest, desc.Size, maxDirManifestBytes)
	}
	return nil
}

// validateDirManifest accepts the flat OCI structure PushDir writes and
// removes the OCI placeholder for an empty directory.
func validateDirManifest(m *ocispec.Manifest) error {
	if m.MediaType != "" && m.MediaType != ocispec.MediaTypeImageManifest {
		return fmt.Errorf("artifact: unexpected manifest media type %q", m.MediaType)
	}
	if m.Subject != nil {
		return errors.New("artifact: directory manifest must not carry a subject")
	}
	if !isEmptyJSONDescriptor(m.Config) {
		return fmt.Errorf("artifact: unexpected directory manifest config %q (%s)", m.Config.MediaType, m.Config.Digest)
	}
	if len(m.Layers) == 1 && isEmptyJSONDescriptor(m.Layers[0]) {
		m.Layers = nil
		return nil
	}
	seen := make(map[string]struct{}, len(m.Layers))
	for _, l := range m.Layers {
		if l.MediaType != mediaTypeFile {
			return fmt.Errorf("artifact: unexpected layer media type %q", l.MediaType)
		}
		if len(l.URLs) != 0 {
			return errors.New("artifact: directory layer must not carry URLs")
		}
		if len(l.Data) != 0 {
			return errors.New("artifact: directory layer must not carry inline data")
		}
		if l.Platform != nil || l.ArtifactType != "" {
			return errors.New("artifact: directory layer must not carry platform or artifact type")
		}
		title, ok := l.Annotations[ocispec.AnnotationTitle]
		if !ok || len(l.Annotations) != 1 {
			return fmt.Errorf("artifact: directory layer %s must carry only %s annotation", l.Digest, ocispec.AnnotationTitle)
		}
		if err := checkEntryName(title); err != nil {
			return err
		}
		if _, dup := seen[title]; dup {
			return fmt.Errorf("artifact: duplicate directory layer %q", title)
		}
		seen[title] = struct{}{}
	}
	return nil
}

// layerFiles names a manifest's layers by their titles.
func layerFiles(layers []ocispec.Descriptor) []File {
	if len(layers) == 0 {
		return nil
	}
	files := make([]File, 0, len(layers))
	for _, l := range layers {
		files = append(files, File{Name: l.Annotations[ocispec.AnnotationTitle], Digest: l.Digest.String(), Size: l.Size})
	}
	return files
}

func readDirManifest(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor) (ocispec.Manifest, error) {
	var m ocispec.Manifest
	if err := validateDirManifestDescriptor(desc); err != nil {
		return m, err
	}
	rc, err := repo.Manifests().Fetch(ctx, desc)
	if err != nil {
		return m, refusal(err)
	}
	defer func() { _ = rc.Close() }()
	mb, err := content.ReadAll(rc, desc)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(mb, &m); err != nil {
		return m, fmt.Errorf("%w: %w", ErrManifest, err)
	}
	if err := validateDirManifest(&m); err != nil {
		return m, fmt.Errorf("%w: %w", ErrManifest, err)
	}
	return m, nil
}

// Resolve fetches only the manifest at ref (repo:tag or repo@digest).
// found is false when the registry has nothing there. A structurally
// invalid manifest is found, with its digest, and returns ErrManifest.
func Resolve(ctx context.Context, ref string) (Located, bool, error) {
	if IsFileRef(ref) {
		return fileResolve(ref)
	}
	repo, target, err := repository(ref)
	if err != nil {
		return Located{}, false, err
	}
	desc, err := repo.Resolve(ctx, target)
	if err != nil {
		if isNotFound(err) {
			return Located{}, false, nil
		}
		return Located{}, false, fmt.Errorf("artifact: resolve %s: %w", ref, refusal(err))
	}
	m, err := readDirManifest(ctx, repo, desc)
	if err != nil {
		if errors.Is(err, ErrManifest) {
			return Located{Digest: desc.Digest.String()}, true, fmt.Errorf("artifact: resolve %s: %w", ref, err)
		}
		return Located{}, false, fmt.Errorf("artifact: resolve %s: %w", ref, err)
	}
	return Located{Digest: desc.Digest.String(), ArtifactType: m.ArtifactType, Annotations: m.Annotations, Files: layerFiles(m.Layers)}, true, nil
}

// PullDir downloads the artifact at ref into dst (files land under their
// titles) and returns the manifest digest.
func PullDir(ctx context.Context, ref, dst string) (string, error) {
	dst, err := filepath.Abs(dst)
	if err != nil {
		return "", err
	}
	if IsFileRef(ref) {
		return filePullDir(ref, dst)
	}
	repo, target, err := repository(ref)
	if err != nil {
		return "", err
	}
	desc, err := repo.Resolve(ctx, target)
	if err != nil {
		return "", fmt.Errorf("artifact: pull %s: %w", ref, refusal(err))
	}
	m, err := readDirManifest(ctx, repo, desc)
	if err != nil {
		return "", fmt.Errorf("artifact: pull %s: %w", ref, err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return "", err
	}
	info, err := os.Lstat(dst)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("artifact: pull destination %s is not a directory", dst)
	}
	// The config is canonical and unnamed. Copy only the validated layers:
	// re-resolving the digest could give ORAS a different media type and
	// let it follow unsigned fields outside layers.
	if err := pullDirLayers(ctx, repo, dst, m.Config, m.Layers); err != nil {
		return "", fmt.Errorf("artifact: pull %s: %w", ref, refusal(err))
	}
	return desc.Digest.String(), nil
}

func pullDirLayers(ctx context.Context, repo *remote.Repository, dst string, config ocispec.Descriptor, layers []ocispec.Descriptor) error {
	const concurrency = 3
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := layers
	if len(config.Data) == 0 {
		jobs = append([]ocispec.Descriptor{config}, layers...)
	}
	created := make([]bool, len(jobs))
	var wg sync.WaitGroup
	var next atomic.Int64
	for range min(concurrency, len(jobs)) {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1) - 1)
				if i >= len(jobs) {
					return
				}
				d := jobs[i]
				var err error
				if d.MediaType == ocispec.MediaTypeEmptyJSON {
					_, err = content.FetchAll(ctx, repo.Blobs(), d)
				} else {
					err = pullDirLayer(ctx, repo, dst, d)
					created[i] = err == nil
				}
				if err != nil {
					cancel(err)
					return
				}
			}
		})
	}
	wg.Wait()
	err := context.Cause(ctx)
	if err == nil {
		return nil
	}
	for i, ok := range created {
		if !ok {
			continue
		}
		name := jobs[i].Annotations[ocispec.AnnotationTitle]
		if rerr := os.Remove(filepath.Join(dst, name)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("artifact: remove %s after failed pull: %w", name, rerr))
		}
	}
	return err
}

// pullDirLayer writes one validated layer without following a pre-existing
// symlink or overwriting any file. The digest and size are checked as it
// streams; a failed copy leaves no file of its own behind.
func pullDirLayer(ctx context.Context, repo *remote.Repository, dst string, l ocispec.Descriptor) (err error) {
	name := l.Annotations[ocispec.AnnotationTitle]
	path := filepath.Join(dst, name)
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("artifact: remove partial %s: %w", name, rerr))
			}
		}
	}()
	rc, err := repo.Blobs().Fetch(ctx, l)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	v := content.NewVerifyReader(rc, l)
	if _, err := io.Copy(out, v); err != nil {
		return err
	}
	return v.Verify()
}

// Delete removes the manifest at ref (a tag or digest). Registries must
// allow deletes (registry:2: REGISTRY_STORAGE_DELETE_ENABLED=true). A
// missing manifest is not an error: the goal is that it be gone. A tag
// is deleted as a tag first (some registries keep tag entries when the
// manifest is deleted by digest), then the manifest by digest.
//
// removed reports whether this call took the reference away. Two
// deleters of one tag race on the registry's one delete, and only the
// one whose delete found it wins. A claim of a parked session is that
// delete, so a caller that is told false lost the claim.
func Delete(ctx context.Context, ref string) (removed bool, err error) {
	if IsFileRef(ref) {
		return fileDelete(ref)
	}
	repo, target, err := repository(ref)
	if err != nil {
		return false, err
	}
	desc, err := repo.Resolve(ctx, target)
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("artifact: delete %s: %w", ref, refusal(err))
	}
	isTag := !strings.HasPrefix(target, "sha256:")
	untagged := false // the tag went by reference, so the manifest's fate does not decide
	if isTag {
		// Registries differ: some delete tags by reference, registry:2
		// refuses (400) and instead drops tags when the manifest goes.
		switch err := deleteByReference(ctx, repo, target); {
		case err == nil:
			removed, untagged = true, true
		case isNotFound(err):
			untagged = true // another deleter took it first
		case errors.Is(err, errUntagUnsupported):
		default:
			return false, fmt.Errorf("artifact: untag %s: %w", ref, refusal(err))
		}
	}
	if err := repo.Manifests().Delete(ctx, desc); err != nil && !isNotFound(err) {
		return false, fmt.Errorf("artifact: delete %s: %w", ref, refusal(err))
	} else if !untagged {
		removed = err == nil
	}
	if isTag {
		// Either path must have made the tag stop pointing at the manifest.
		if again, err := repo.Resolve(ctx, target); err == nil && again.Digest == desc.Digest {
			return false, fmt.Errorf("artifact: %s still resolves after delete; the registry does not support deletion", ref)
		}
	}
	return removed, nil
}

var errUntagUnsupported = errors.New("registry does not delete by tag")

// deleteByReference issues DELETE /v2/<name>/manifests/<tag>, which the
// distribution API allows for tags where the registry supports it.
func deleteByReference(ctx context.Context, repo *remote.Repository, tag string) error {
	scheme := "https"
	if repo.PlainHTTP {
		scheme = "http"
	}
	url := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, repo.Reference.Registry, repo.Reference.Repository, tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return err
	}
	resp, err := repo.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return errdef.ErrNotFound
	case http.StatusBadRequest, http.StatusMethodNotAllowed:
		return errUntagUnsupported
	default:
		return fmt.Errorf("http %d", resp.StatusCode)
	}
}

// isNotFound recognises a missing tag or manifest however the registry
// and client phrase it. A refused redirect is never one, whatever its
// Location says.
func isNotFound(err error) bool {
	if errors.Is(err, errdef.ErrNotFound) {
		return true
	}
	var ec *errcode.ErrorResponse
	if errors.As(err, &ec) && ec.StatusCode == 404 {
		return true
	}
	return strings.Contains(strings.ToLower(refusal(err).Error()), "not found")
}

// Repository is the remote.Repository for callers that need it directly.
func Repository(ref string) (*remote.Repository, string, error) { return repository(ref) }
