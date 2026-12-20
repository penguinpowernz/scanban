package main

import (
	"fmt"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/penguinpowernz/scanban/pkg/dropin"
)

// input is a minimal single line text input.
type input struct {
	val []rune
	pos int
}

func newInput(s string) *input { r := []rune(s); return &input{val: r, pos: len(r)} }

func (in *input) String() string { return string(in.val) }

// handle applies an editing key, reporting whether it was consumed.
func (in *input) handle(msg tea.KeyMsg) bool {
	switch msg.Type {
	case tea.KeyRunes, tea.KeySpace:
		r := msg.Runes
		if msg.Type == tea.KeySpace && len(r) == 0 {
			r = []rune{' '}
		}
		rest := append([]rune{}, in.val[in.pos:]...)
		in.val = append(append(in.val[:in.pos], r...), rest...)
		in.pos += len(r)
	case tea.KeyBackspace:
		if in.pos > 0 {
			in.val = append(in.val[:in.pos-1], in.val[in.pos:]...)
			in.pos--
		}
	case tea.KeyDelete:
		if in.pos < len(in.val) {
			in.val = append(in.val[:in.pos], in.val[in.pos+1:]...)
		}
	case tea.KeyLeft:
		if in.pos > 0 {
			in.pos--
		}
	case tea.KeyRight:
		if in.pos < len(in.val) {
			in.pos++
		}
	case tea.KeyHome, tea.KeyCtrlA:
		in.pos = 0
	case tea.KeyEnd, tea.KeyCtrlE:
		in.pos = len(in.val)
	case tea.KeyCtrlU:
		in.val, in.pos = nil, 0
	default:
		return false
	}
	return true
}

// render draws the input in width cells, with a cursor when focused.
func (in *input) render(width int, focused bool, hint string) string {
	if width < 2 {
		return ""
	}
	if len(in.val) == 0 && !focused {
		return dimStyle.Render(truncate(hint, width))
	}
	start := 0
	if in.pos >= width {
		start = in.pos - width + 1
	}
	var b strings.Builder
	for i := start; i < len(in.val) && i-start < width; i++ {
		if focused && i == in.pos {
			b.WriteString(cursorLine.Render(string(in.val[i])))
		} else {
			b.WriteRune(in.val[i])
		}
	}
	if focused && in.pos == len(in.val) {
		b.WriteString(cursorLine.Render(" "))
	}
	return b.String()
}

// Pseudo-field ids used for focus, besides 0..numFields-1.
const (
	focusTarget  = -2
	focusNewFile = -1
)

type form struct {
	isNew bool
	orig  string // name of the scan being edited
	enab  bool   // enabled state of the scan being edited

	files   []*dropin.File
	target  int // index into files, or len(files) for "new file..."
	newFile *input

	inputs [numFields]*input
	focus  int
	err    error
}

// newForm opens an editor. For an edit, item gives the scan; for a new
// scan item is nil and defTarget picks the initial file.
func newForm(files []*dropin.File, item *scanItem, defTarget int) *form {
	f := &form{files: files, newFile: newInput(""), enab: true}
	var vals [numFields]string
	if item != nil {
		vals = scanToFields(item.Scan)
		f.orig, f.enab = item.Scan.Name, item.Scan.Enabled
		f.focus = fName
	} else {
		f.isNew = true
		f.target = defTarget
		if f.target < 0 || f.target > len(files) {
			f.target = len(files)
		}
		f.focus = focusTarget
	}
	for i := range f.inputs {
		f.inputs[i] = newInput(vals[i])
	}
	return f
}

// order lists the focusable ids top to bottom.
func (f *form) order() []int {
	var o []int
	if f.isNew {
		o = append(o, focusTarget)
		if f.newFileSelected() {
			o = append(o, focusNewFile)
		}
	}
	for i := 0; i < numFields; i++ {
		o = append(o, i)
	}
	return o
}

func (f *form) newFileSelected() bool { return f.target >= len(f.files) }

func (f *form) move(d int) {
	o := f.order()
	for i, id := range o {
		if id == f.focus {
			f.focus = o[(i+d+len(o))%len(o)]
			return
		}
	}
	f.focus = o[0]
}

func (f *form) values() (v [numFields]string) {
	for i, in := range f.inputs {
		v[i] = in.String()
	}
	return v
}

// scan reads the form into a scan and validates it.
func (f *form) scan() (dropin.Scan, error) {
	s, err := fieldsToScan(f.values(), f.enab)
	if err != nil {
		return s, err
	}
	return s, s.Validate()
}

// key handles a keypress. It returns done=true on a save or cancel.
func (f *form) key(msg tea.KeyMsg) (save, cancel bool) {
	switch msg.String() {
	case "esc", "ctrl+c":
		return false, true
	case "ctrl+s":
		return true, false
	case "tab", "down":
		f.move(1)
		return
	case "shift+tab", "up":
		f.move(-1)
		return
	case "enter":
		if f.focus != focusTarget {
			f.move(1)
		}
		return
	}
	switch {
	case f.focus == focusTarget:
		switch msg.String() {
		case "left", "h":
			f.target = (f.target + len(f.files)) % (len(f.files) + 1)
		case "right", "l":
			f.target = (f.target + 1) % (len(f.files) + 1)
		}
	case f.focus == focusNewFile:
		f.newFile.handle(msg)
	default:
		f.inputs[f.focus].handle(msg)
	}
	return
}

// save writes the scan, creating the target file if needed. It returns the
// file written.
func (f *form) save(dir string) (*dropin.File, error) {
	s, err := f.scan()
	if err != nil {
		return nil, err
	}
	if !f.isNew {
		for _, d := range f.files {
			for _, old := range d.Scans {
				if old.Name == f.orig {
					return d, d.SaveScan(f.orig, s)
				}
			}
		}
		return nil, fmt.Errorf("scan %q is no longer in any file", f.orig)
	}

	var file *dropin.File
	if f.newFileSelected() {
		name := strings.TrimSuffix(strings.TrimSpace(f.newFile.String()), ".toml")
		if name == "" || strings.ContainsAny(name, "/\\") || name != filepath.Base(name) {
			return nil, fmt.Errorf("enter a plain file name for the new drop-in")
		}
		if file, err = dropin.Create(dir, name); err != nil {
			return nil, err
		}
	} else {
		file = f.files[f.target]
	}
	return file, file.SaveScan("", s)
}

func (f *form) view(width int) string {
	const labelW = 10
	iw := max(width-labelW-6, 10)
	var b strings.Builder
	title := "Edit scan " + f.orig
	if f.isNew {
		title = "New scan"
	}
	b.WriteString(titleStyle.Render(title) + "\n\n")

	label := func(s string, focused bool) string {
		s = padRight(s, labelW)
		if focused {
			return titleStyle.Render(s)
		}
		return s
	}
	if f.isNew {
		names := make([]string, 0, len(f.files)+1)
		for _, d := range f.files {
			names = append(names, d.Name)
		}
		names = append(names, "new file...")
		cur := names[f.target]
		b.WriteString(label("file", f.focus == focusTarget) + " ◀ " + cur + " ▶" + dimStyle.Render("  (←/→ to choose)") + "\n")
		if f.newFileSelected() {
			b.WriteString(label("file name", f.focus == focusNewFile) + " " + f.newFile.render(iw, f.focus == focusNewFile, "name without .toml") + "\n")
		}
	}
	for i := 0; i < numFields; i++ {
		b.WriteString(label(fieldSpecs[i].label, f.focus == i) + " " + f.inputs[i].render(iw, f.focus == i, fieldSpecs[i].hint) + "\n")
	}
	b.WriteString("\n")
	if f.err != nil {
		for _, l := range wrap(f.err.Error(), width-4) {
			b.WriteString(offStyle.Render(l) + "\n")
		}
	}
	return boxStyle.Width(width - 2).Render(strings.TrimRight(b.String(), "\n"))
}
