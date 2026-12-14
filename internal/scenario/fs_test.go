package scenario

import (
	"io/fs"
	"testing/fstest"
)

type fsys = fs.FS

type mapFS map[string]string

func (m mapFS) Open(name string) (fs.File, error) {
	t := fstest.MapFS{}
	for k, v := range m {
		t[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return t.Open(name)
}
