package config

import (
	"os"
	"path/filepath"
	"testing"
)

// update_check is an optional key: absent it reads as allowed; the full parser accepts it.
func TestUpdateCheckKey(t *testing.T) {
	if c := mustParse(t, string(defaultYAML), Options{}); c.UpdateCheck != nil {
		t.Fatal("the default sets no update_check")
	}
	if c := mustParse(t, string(defaultYAML)+"update_check: false\n", Options{}); c.UpdateCheck == nil || *c.UpdateCheck {
		t.Fatal("update_check: false not decoded")
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		path string
		want bool
	}{
		{"", true},
		{write("absent.yaml", string(defaultYAML)), true},
		{write("on.yaml", "update_check: true\n"), true},
		{write("off.yaml", string(defaultYAML)+"update_check: false\n"), false},
		{write("broken.yaml", "update_check: [\n"), false},
		{filepath.Join(dir, "missing.yaml"), false},
	} {
		if got := UpdateCheckAllowed(c.path); got != c.want {
			t.Errorf("%q: got %v, want %v", c.path, got, c.want)
		}
	}
}
