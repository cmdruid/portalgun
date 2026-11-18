package blue

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase O", "Versions"): the check made before
// the state directory is opened decides exactly what LoadConfig decides
// about the configuration file: it passes a file only if LoadConfig accepts
// it as current, and otherwise gives the same refusal. A field in another
// letter case, an unknown field, a repeated field, a second value after the
// object and a file over the limit are each refused by both.
func TestCheckVersionAgreesWithLoadConfig(t *testing.T) {
	good := configJSON{Format: configFormat, Tunnel: testTunnel, AdminKey: newAdmin(t).Public().String(), Authority: "https://ca.example.test/dir", Profile: "shortlived"}
	b, _ := json.Marshal(good)
	g := string(b)
	if !strings.HasPrefix(g, `{"format":2,`) {
		t.Fatalf("%s", g)
	}
	for _, tc := range []struct {
		name, data string
		want       error
	}{
		{"current", g, nil},
		{"format letter case", strings.Replace(g, `"format":2`, `"FORMAT":2`, 1), ErrConfig},
		{"another field's letter case", strings.Replace(g, `"tunnel"`, `"Tunnel"`, 1), ErrConfig},
		{"unknown field", strings.Replace(g, `"format":2`, `"format":2,"x":1`, 1), ErrConfig},
		{"repeated format", strings.Replace(g, `"format":2`, `"format":2,"format":2`, 1), ErrConfig},
		{"repeated format, the other first", strings.Replace(g, `"format":2`, `"format":1,"format":2`, 1), ErrConfig},
		{"trailing value", g + "{}", ErrConfig},
		{"over the limit", g + strings.Repeat(" ", maxConfig), ErrConfig},
		{"another format", strings.Replace(g, `"format":2`, `"format":3`, 1), ErrOtherVersion},
		{"another format, unknown field", strings.Replace(g, `"format":2`, `"format":1,"x":1`, 1), ErrOtherVersion},
		{"a value setup would refuse", strings.Replace(g, "https://", "http://", 1), ErrConfig},
		{"not an object", `[` + g + `]`, ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newState(t)
			if err := d.Write(configFile, []byte(tc.data)); err != nil {
				// A file over the limit may be refused to Write: then it is
				// written plainly, as another writer could.
				if err := os.WriteFile(filepath.Join(d.Path(), configFile), []byte(tc.data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, loadErr := LoadConfig(d)
			checkErr := CheckVersion(d.Path(), true)
			if !errors.Is(loadErr, tc.want) && !(tc.want == nil && loadErr == nil) {
				t.Fatalf("LoadConfig: %v; want %v", loadErr, tc.want)
			}
			if checkErr != loadErr {
				t.Fatalf("CheckVersion %v, LoadConfig %v", checkErr, loadErr)
			}
		})
	}
}
