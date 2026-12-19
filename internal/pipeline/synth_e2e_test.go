package pipeline

// Phase 8c dress rehearsal (env-gated): flatten the real repo-less
// bootc image (8a), label it with its own SELinux policy (8b),
// synthesize the OSTree repository (8c), and validate the result with
// the image's own ostree binary in a container — the plan's 8c gate
// ("validates under the in-image ostree binary before any boot is
// attempted").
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

	"github.com/bootc-qcow2-builder/internal/containerfs"
	"github.com/bootc-qcow2-builder/internal/image"
	"github.com/bootc-qcow2-builder/internal/ostree"
	"github.com/bootc-qcow2-builder/internal/selinux"
	"github.com/bootc-qcow2-builder/internal/stage"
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

	// 8a: flatten the container filesystem.
	e, err := image.ResolveImage(imgPath)
	if err != nil {
		t.Fatalf("ResolveImage: %v", err)
	}
	defer e.Close()
	tree, stats, err := containerfs.FlattenWithStats(e.LayerPaths)
	if err != nil {
		t.Fatalf("Flatten: %v", err)
	}
	t.Logf("flattened: %+v", stats)

	// 8b: label with the image's own policy.
	policyFile := func(name string) []byte {
		t.Helper()
		n, ok := tree.Node("/etc/selinux/targeted/contexts/files/" + name)
		if !ok || n.Type != stage.TypeFile {
			return nil
		}
		return n.Content
	}
	labeler, err := selinux.NewLabeler(
		policyFile("file_contexts"),
		policyFile("file_contexts.homedirs"),
		policyFile("file_contexts.local"),
		policyFile("file_contexts.subs"),
		policyFile("file_contexts.subs_dist"))
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}
	labeled, unlabeled := 0, 0
	for _, p := range tree.Paths() {
		if p == "/" {
			continue
		}
		n, _ := tree.Node(p)
		kind := selinux.KindReg
		switch n.Type {
		case stage.TypeDirectory:
			kind = selinux.KindDir
		case stage.TypeSymlink:
			kind = selinux.KindLnk
		}
		ctx, ok, err := labeler.Lookup(p, kind)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", p, err)
		}
		if !ok {
			unlabeled++
			continue
		}
		if n.Xattrs == nil {
			n.Xattrs = map[string][]byte{}
		}
		n.Xattrs["security.selinux"] = append([]byte(ctx), 0)
		labeled++
	}
	t.Logf("labeled %d nodes (%d without a policy match)", labeled, unlabeled)

	// 8c: synthesize the repository.
	repo, err := ostree.SynthesizeRepo(tree, ostree.SynthOptions{
		Subject:   "bootc-qcow2-builder Phase 8 synthesis",
		Timestamp: 0,
	})
	if err != nil {
		t.Fatalf("SynthesizeRepo: %v", err)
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
