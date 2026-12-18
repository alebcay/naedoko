package disk

import "os"

// unixFileMode converts a unix permission+setid+sticky mode word (as stored
// in OSTree objects, i.e. mode & 0o7777) into an os.FileMode understood by
// go-diskfs: the special bits live in the high FileMode bits, not in 0o4000
// etc. Passing the raw word straight to Chmod silently drops setuid,
// setgid and sticky.
func unixFileMode(mode uint32) os.FileMode {
	m := os.FileMode(mode & 0o777)
	if mode&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if mode&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}
