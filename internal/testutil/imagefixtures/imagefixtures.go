// Package imagefixtures provides shared test helpers that build synthetic
// bootc image fixtures (docker-save directories, OCI layouts, layer tars).
package imagefixtures

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bootc-qcow2-builder/internal/testutil/golden"
)

func MustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

// buildLayerTar builds a synthetic docker-save layer tar containing the
// golden OSTree objects plus two decoys that must NOT be picked up as objects.

func BuildLayerTar(t *testing.T) []byte {
	t.Helper()
	buf := &bytes.Buffer{}
	tw := tar.NewWriter(buf)

	add := func(hash, ext string, content []byte, mode uint32, uid, gid int, typeflag byte, linkname string) {
		t.Helper()
		hdr := &tar.Header{
			Name:     "sysroot/ostree/repo/objects/" + hash[:2] + "/" + hash[2:] + ext,
			Mode:     int64(mode),
			Uid:      uid,
			Gid:      gid,
			Typeflag: typeflag,
			Linkname: linkname,
		}
		if typeflag == tar.TypeSymlink {
			hdr.Size = 0
		} else {
			hdr.Size = int64(len(content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(content) > 0 {
			if _, err := tw.Write(content); err != nil {
				t.Fatal(err)
			}
		}
	}

	meta := func(hash, ext string, content []byte) {
		add(hash, ext, content, 0o644, 0, 0, tar.TypeReg, "")
	}

	// Commit and its object graph (GLib-produced golden fixtures).
	meta(golden.CommitHash, ".commit", MustDecodeHex(t, golden.Commit))
	meta(golden.DirTreeRootHash, ".dirtree", MustDecodeHex(t, golden.DirTreeRoot))
	meta(golden.DirTreeEtcHash, ".dirtree", MustDecodeHex(t, golden.DirTreeEtc))
	meta(golden.DirTreeEmptyHash, ".dirtree", MustDecodeHex(t, golden.DirTreeEmpty))
	meta(golden.DirMetaRootHash, ".dirmeta", MustDecodeHex(t, golden.DirMetaRoot))
	meta(golden.DirMetaEtcHash, ".dirmeta", MustDecodeHex(t, golden.DirMetaEtc))

	// File objects. a.txt is owned by uid/gid 1000; passwd is root-owned 0640;
	// link.txt is a symlink to /a.txt.
	add(golden.FileHashATxt, ".file", []byte("hello from a.txt\n"), 0o644, 1000, 1000, tar.TypeReg, "")
	add(golden.FileHashPasswd, ".file", []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o640, 0, 0, tar.TypeReg, "")
	add(golden.FileHashEmpty, ".file", nil, 0o777, 0, 0, tar.TypeSymlink, "/a.txt")
	meta(golden.XattrsLinkATxtHash, ".file-xattrs-link", MustDecodeHex(t, golden.XattrsLinkATxt))

	// Decoys: object-looking names outside objects/ and a bad hash inside.
	if err := tw.WriteHeader(&tar.Header{Name: "usr/share/doc/readme.txt", Mode: 0o644, Size: int64(len("not an object")), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("not an object")); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "sysroot/ostree/repo/objects/ab/short.file", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// writeDockerSaveDir writes a docker-save directory with one layer.

func WriteDockerSaveDir(t *testing.T, dir string, layer []byte) {
	t.Helper()
	manifest := `[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["layer1.tar"]}]`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "layer1.tar"), layer, 0o644); err != nil {
		t.Fatal(err)
	}
}

// WriteOCILayoutWithConfig writes an OCI layout directory with one gzipped
// layer blob and an image config blob with the given labels.

func WriteOCILayoutWithConfig(t *testing.T, dir string, layer []byte, config []byte) {
	t.Helper()
	if len(config) == 0 {
		config = []byte(`{}`)
	}
	ociLayout := `{"imageLayoutVersion":"1.0.0"}`
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(ociLayout), 0o644); err != nil {
		t.Fatal(err)
	}

	// Gzip the layer blob.
	gzBuf := &bytes.Buffer{}
	gz := gzip.NewWriter(gzBuf)
	if _, err := gz.Write(layer); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	layerDigest := sha256.Sum256(gzBuf.Bytes())
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", hex.EncodeToString(layerDigest[:])), gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	configDigest := sha256.Sum256(config)
	if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", hex.EncodeToString(configDigest[:])), config, 0o644); err != nil {
		t.Fatal(err)
	}

	manifest := map[string]interface{}{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]interface{}{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    "sha256:" + hex.EncodeToString(configDigest[:]),
		},
		"layers": []map[string]interface{}{
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + hex.EncodeToString(layerDigest[:])},
		},
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := sha256.Sum256(manifestJSON)
	if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", hex.EncodeToString(manifestDigest[:])), manifestJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	index := map[string]interface{}{
		"schemaVersion": 2,
		"manifests": []map[string]interface{}{
			{
				"mediaType":   "application/vnd.oci.image.manifest.v1+json",
				"digest":      "sha256:" + hex.EncodeToString(manifestDigest[:]),
				"size":        len(manifestJSON),
				"annotations": map[string]string{"org.opencontainers.image.ref.name": "synthetic-oci:latest"},
			},
		},
	}
	indexJSON, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), indexJSON, 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeOCILayout writes an OCI layout directory with one gzipped layer blob.

func WriteOCILayout(t *testing.T, dir string, layer []byte) {
	t.Helper()
	WriteOCILayoutWithConfig(t, dir, layer, nil)
}
