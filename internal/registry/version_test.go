package registry

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase O"): the version check passes a file whose version cannot be read only when a journal that is not empty lies beside it; a version read and different is refused whatever lies beside the file, and a version read and current passes.
func TestVersionVerdict(t *testing.T) {
	current := strconv.Itoa(SchemaVersion)
	other := strconv.Itoa(SchemaVersion - 1)
	unread := errors.New("the read failed")
	for _, c := range []struct {
		what    string
		v       string
		err     error
		journal bool
		want    error
	}{
		{"current, no journal", current, nil, false, nil},
		{"current, journal", current, nil, true, nil},
		{"other, no journal", other, nil, false, ErrSchema},
		{"other, journal", other, nil, true, ErrSchema},
		{"unread, no journal", "", unread, false, ErrSchema},
		{"unread, journal", "", unread, true, nil},
	} {
		if got := versionVerdict(c.v, c.err, c.journal); got != c.want {
			t.Errorf("%s: got %v, want %v", c.what, got, c.want)
		}
	}
}

// stageTornCommit leaves the registry file in dir as a crash in the middle
// of a commit leaves it: every page after the first is overwritten, and the
// original pages are in a rollback journal beside it, in SQLite's journal
// format (a header of one 512-byte sector, then for each page its number, its
// bytes and a checksum). It returns the registry file's bytes as they were,
// and the torn file's.
func stageTornCommit(t *testing.T, dir string) (whole, torn []byte) {
	t.Helper()
	path := filepath.Join(dir, FileName)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ps := int(binary.BigEndian.Uint16(whole[16:18]))
	if ps == 1 {
		ps = 65536
	}
	pages := len(whole) / ps
	if pages < 3 || len(whole)%ps != 0 {
		t.Fatalf("a registry of %d bytes in pages of %d", len(whole), ps)
	}
	const nonce = 0x0a0b0c0d
	j := make([]byte, 512)
	copy(j, []byte{0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7})
	binary.BigEndian.PutUint32(j[8:], uint32(pages-1))
	binary.BigEndian.PutUint32(j[12:], nonce)
	binary.BigEndian.PutUint32(j[16:], uint32(pages))
	binary.BigEndian.PutUint32(j[20:], 512)
	binary.BigEndian.PutUint32(j[24:], uint32(ps))
	torn = bytes.Clone(whole)
	for pg := 2; pg <= pages; pg++ {
		page := whole[(pg-1)*ps : pg*ps]
		sum := uint32(nonce)
		for i := ps - 200; i > 0; i -= 200 {
			sum += uint32(page[i])
		}
		j = binary.BigEndian.AppendUint32(j, uint32(pg))
		j = append(j, page...)
		j = binary.BigEndian.AppendUint32(j, sum)
		copy(torn[(pg-1)*ps:pg*ps], bytes.Repeat([]byte{0xff}, ps))
	}
	if err := os.WriteFile(path, torn, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+journalSuffix, j, 0o600); err != nil {
		t.Fatal(err)
	}
	return whole, torn
}

// Proves SPEC §6 ("Proposed for phase O"): a registry of the current version left torn by a crash in the middle of a commit, with its journal hot beside it, is not refused as another version: the check lets it through, the ordinary open rolls the journal back, and what the registry held is held again. Without the journal, or with an empty one, the same torn file is refused and nothing is changed.
func TestTornCommitWithHotJournalIsRecovered(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "admin")
	r, _ := openDir(t, dir)
	addRed(t, r, "r1", "example.test")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	whole, torn := stageTornCommit(t, dir)
	path := filepath.Join(dir, FileName)
	journal, err := os.ReadFile(path + journalSuffix)
	if err != nil {
		t.Fatal(err)
	}

	// The torn file's version cannot be read: with no journal, or an empty
	// one, that is a refusal, and nothing is changed.
	for _, c := range []struct {
		what string
		jrn  []byte
	}{{"no journal", nil}, {"empty journal", []byte{}}} {
		if c.jrn == nil {
			if err := os.Remove(path + journalSuffix); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path+journalSuffix, c.jrn, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckVersion(dir); !errors.Is(err, ErrSchema) {
			t.Fatalf("%s: got %v, want ErrSchema", c.what, err)
		}
		if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, torn) {
			t.Fatalf("%s: the file changed (%v)", c.what, err)
		}
	}

	// With the journal hot, the check lets it through, and Open recovers it.
	if err := os.WriteFile(path+journalSuffix, journal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersion(dir); err != nil {
		t.Fatalf("hot journal: got %v, want nil", err)
	}
	r2, _ := openDir(t, dir)
	if red, err := r2.GetRed("r1"); err != nil || red.Name != "r1" {
		t.Fatalf("the gateway is not held again: %v", err)
	}
	if err := r2.Close(); err != nil {
		t.Fatal(err)
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, whole) {
		t.Fatalf("the file is not as it was before the crash (%v)", err)
	}
	if _, err := os.Stat(path + journalSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the journal is still there: %v", err)
	}
	if err := CheckVersion(dir); err != nil {
		t.Fatal(err)
	}
}
