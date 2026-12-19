package pipeline

// Phase 8c/8d dress rehearsal (env-gated): run the production repo-less
// path (8a flatten, 8b labeling, 8d bootc commit-tree transform, 8c
// object synthesis) on the real repo-less bootc image and validate the
// synthesized repository with the image's own ostree binary in a
// container — the plan's pre-boot gate ("validates under the in-image
// ostree binary before any boot is attempted").
//
//	UCORE_IMAGE=ucore-user.tar \
//	UCORE_IMAGE_REF=localhost/ucore:latest \
//	  go test ./internal/pipeline/ -run TestSynthesizedRepoPassesInImageOstree -v -timeout 2h

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"testing"

	"github.com/bootc-qcow2-builder/internal/image"
	"github.com/bootc-qcow2-builder/internal/ostree"
)

func TestSynthesizedRepoPassesInImageOstree(t *testing.T) {
	imgPath := os.Getenv("UCORE_IMAGE")
	if imgPath == "" {
		t.Skip("set UCORE_IMAGE=<docker-save tar of the repo-less image> (and optionally UCORE_IMAGE_REF)")
	}
	imageRef := os.Getenv("UCORE_IMAGE_REF")
	if imageRef == "" {
		imageRef = "localhost/ucore:latest"
	}
	podman, err := exec.LookPath("podman")
	if err != nil {
		t.Skip("podman not available")
	}

	// The production repo-less path: flatten, label with the image's own
	// policy, apply the bootc commit-tree semantics, synthesize.
	e, err := image.ResolveImage(imgPath)
	if err != nil {
		t.Fatalf("ResolveImage: %v", err)
	}
	defer e.Close()
	logf := func(format string, args ...interface{}) { t.Logf(format, args...) }
	repo, _, err := buildRepolessStore(e.LayerPaths, repolessCommitInfo(e.ConfigJSON, e.ManifestJSON, offlineConfigLabels(e.ConfigJSON)), logf)
	if err != nil {
		t.Fatalf("buildRepolessStore: %v", err)
	}
	t.Logf("synthesized commit %s (%d objects)", repo.Commit, len(repo.Objects))

	// The repository is streamed into the container as a tar (built
	// in-memory from the synthesized objects): a bind mount would go
	// through virtiofsd, which runs as the unprivileged build user and
	// cannot read mode-0000 objects like /etc/shadow.
	repoTar := tarRepoForContainer(t, repo)

	// The image's own ostree validates the repository.
	checks := []string{
		"ostree --repo=/repo fsck",
		"ostree --repo=/repo log default",
		"ostree --repo=/repo ls " + repo.Commit,
		"ostree --repo=/repo ls " + repo.Commit + " /usr",
		"ostree --repo=/repo ls " + repo.Commit + " /usr/etc",
	}
	for _, check := range checks {
		cmd := exec.Command(podman, "run", "--rm", "-i", imageRef,
			"sh", "-c", "rm -rf /repo && mkdir /repo && tar -C /repo -xf - && "+check)
		cmd.Stdin = bytes.NewReader(repoTar)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s failed: %v\n%s", check, err, out)
		}
		t.Logf("%s: ok (%d bytes output)", check, len(out))
	}
}

// tarRepoForContainer packs the synthesized repository into an
// uncompressed tar stream for extraction inside the container. Object
// files carry their real modes (including 0000 for /etc/shadow);
// symlinks carry mode 0777; ownership is root.
func tarRepoForContainer(t *testing.T, repo *ostree.SynthRepo) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mkdir := func(name string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("objects")
	mkdir("refs")
	mkdir("refs/heads")
	mkdir("refs/remotes")
	mkdir("tmp")
	mkdir("extensions")
	config := "[core]\nrepo_version=1\nmode=bare-split-xattrs\n"
	if err := tw.WriteHeader(&tar.Header{Name: "config", Mode: 0o644, Size: int64(len(config))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(config)); err != nil {
		t.Fatal(err)
	}
	ref := repo.Commit + "\n"
	if err := tw.WriteHeader(&tar.Header{Name: "refs/heads/default", Mode: 0o644, Size: int64(len(ref))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(ref)); err != nil {
		t.Fatal(err)
	}
	for _, o := range repo.Objects {
		name := "objects/" + o.Name[:2] + "/" + o.Name[2:] + o.Type
		mode := o.Mode
		if mode == 0 && !o.HasMode {
			mode = 0o644
		}
		if o.IsSymlink {
			if err := tw.WriteHeader(&tar.Header{
				Name: name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: o.SymlinkTarget,
				Uid: o.UID, Gid: o.GID,
			}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: int64(mode), Size: int64(len(o.Data)),
			Uid: o.UID, Gid: o.GID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(o.Data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
