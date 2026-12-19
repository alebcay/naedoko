package selinux

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestLabelerMatchesMatchpathcon is the Phase 8b gate: the labeler must
// reproduce `matchpathcon` output for every path of the real image.
//
// Generate the inputs inside the image (the policy it ships) and the
// oracle with:
//
//	podman create --name oracle <image>
//	podman export oracle > export.tar
//	podman rm oracle
//	# extract etc/selinux/targeted/contexts/files/* from export.tar
//	# from export.tar write paths-kinds.txt: "<D|F|L>\t<path>" per entry
//	podman run --rm -i <image> sh -c 'xargs -d "\n" /usr/sbin/matchpathcon' \
//	  < paths.txt > labels.txt
//
//	SELINUX_FCONTEXTS=.../file_contexts \
//	SELINUX_HOMEDIRS=.../file_contexts.homedirs \
//	SELINUX_LOCAL=.../file_contexts.local \
//	SELINUX_SUBS=.../file_contexts.subs \
//	SELINUX_SUBS_DIST=.../file_contexts.subs_dist \
//	SELINUX_ORACLE=.../labels.txt \
//	SELINUX_PATHS=.../paths-kinds.txt \
//	  go test ./internal/selinux/ -run TestLabelerMatchesMatchpathcon -v -timeout 1h
//
// matchpathcon lstats every path; the paths exist inside the image
// container, so the oracle is kind-aware (S_IFREG/S_IFDIR/S_IFLNK).
// The paths file supplies the same kind per entry, so the test
// exercises the labeler exactly the way the pipeline will use it.
func TestLabelerMatchesMatchpathcon(t *testing.T) {
	fcPath := os.Getenv("SELINUX_FCONTEXTS")
	oraclePath := os.Getenv("SELINUX_ORACLE")
	pathsPath := os.Getenv("SELINUX_PATHS")
	if fcPath == "" || oraclePath == "" || pathsPath == "" {
		t.Skip("set SELINUX_FCONTEXTS, SELINUX_ORACLE and SELINUX_PATHS (see the test comment)")
	}
	read := func(env string) []byte {
		if p := os.Getenv(env); p != "" {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", env, err)
			}
			return b
		}
		return nil
	}
	l, err := NewLabeler(
		readFileOrDie(t, fcPath),
		read("SELINUX_HOMEDIRS"),
		read("SELINUX_LOCAL"),
		read("SELINUX_SUBS"),
		read("SELINUX_SUBS_DIST"),
	)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}

	kindOf := map[byte]Kind{'D': KindDir, 'F': KindReg, 'L': KindLnk}

	oracle, err := os.Open(oraclePath)
	if err != nil {
		t.Fatal(err)
	}
	defer oracle.Close()
	want := map[string]string{}
	sc := bufio.NewScanner(oracle)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		path, ctx, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			t.Fatalf("oracle line without a tab: %q", sc.Text())
		}
		want[path] = ctx
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	paths, err := os.Open(pathsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer paths.Close()
	psc := bufio.NewScanner(paths)
	psc.Buffer(make([]byte, 1024*1024), 1024*1024)
	var mismatches []string
	n := 0
	for psc.Scan() {
		line := psc.Text()
		kindCh, path, ok := strings.Cut(line, "\t")
		if !ok || len(kindCh) != 1 {
			t.Fatalf("paths line malformed: %q", line)
		}
		kind, ok := kindOf[kindCh[0]]
		if !ok {
			t.Fatalf("unknown kind %q in %q", kindCh, line)
		}
		w, present := want[path]
		if !present {
			mismatches = append(mismatches, fmt.Sprintf("%s: no oracle entry", path))
			continue
		}
		got, found, err := l.Lookup(path, kind)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", path, err)
		}
		if !found {
			mismatches = append(mismatches, fmt.Sprintf("%s (%v): got <none>, want %s", path, kind, w))
		} else if got != w {
			mismatches = append(mismatches, fmt.Sprintf("%s (%v): got %s, want %s", path, kind, got, w))
		}
		n++
		if len(mismatches) >= 25 {
			break
		}
	}
	if err := psc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, m := range mismatches {
		t.Errorf("mismatch: %s", m)
	}
	if len(mismatches) == 0 {
		t.Logf("oracle: %d/%d paths match matchpathcon exactly", n, n)
	}
}

func readFileOrDie(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
