package disk

import (
	"fmt"
)

// Directory methods

// Name returns the name of the directory.
func (d *Directory) Name() string {
	return d.name
}

// Type returns that this is a directory.
func (d *Directory) Type() EntryType {
	return EntryTypeDirectory
}

// AddEntry adds an entry to the directory.
func (d *Directory) AddEntry(e Entry) error {
	if e.Name() == "" {
		return fmt.Errorf("entry has empty name")
	}
	d.entries[e.Name()] = e
	return nil
}

// GetEntry retrieves an entry by name.
func (d *Directory) GetEntry(name string) (Entry, bool) {
	e, ok := d.entries[name]
	return e, ok
}

// RemoveEntry removes an entry from the directory.
func (d *Directory) RemoveEntry(name string) {
	delete(d.entries, name)
}

// ListEntries returns all entries in the directory.
func (d *Directory) ListEntries() []Entry {
	entries := make([]Entry, 0, len(d.entries))
	for _, e := range d.entries {
		entries = append(entries, e)
	}
	return entries
}

// Count returns the number of entries in the directory.
func (d *Directory) Count() int {
	return len(d.entries)
}

// HasEntry returns true if the directory contains an entry with the given name.
func (d *Directory) HasEntry(name string) bool {
	_, ok := d.entries[name]
	return ok
}
