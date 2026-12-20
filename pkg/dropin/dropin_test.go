package dropin

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mainCfg = `
[actions.echo]
ban = "echo ban {ip}"
`

const sshCfg = `
[scans.ssh]
desc = "ssh brute force"
watch = ["/var/log/auth.log"]
contains = ["Failed password"]
action = "echo"

[scans.ssh-off]
enabled = false
watch = ["/var/log/auth.log"]
contains = ["Invalid user"]
action = "echo"
`

const badActionCfg = `
[scans.web]
watch = ["/var/log/nginx/access.log"]
contains = ["wp-login"]
action = "nope"
`

func write(t *testing.T, path, data string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	require.NoError(t, os.WriteFile(path, []byte(data), 0600))
}

func setup(t *testing.T) (cfgFile, dir string) {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	root := t.TempDir()
	cfgFile = filepath.Join(root, "scanban.toml")
	dir = filepath.Join(root, "scanban.d")
	write(t, cfgFile, mainCfg)
	write(t, filepath.Join(dir, "sshd.toml"), sshCfg)
	write(t, filepath.Join(dir, "web.toml.disabled"), badActionCfg)
	write(t, filepath.Join(dir, "README"), "not a config")
	write(t, filepath.Join(dir, "broken.toml.disabled"), "[scans.x\n")
	return cfgFile, dir
}

func TestList(t *testing.T) {
	_, dir := setup(t)

	files, err := List(dir)
	require.NoError(t, err)
	require.Len(t, files, 3)

	assert.Equal(t, "broken.toml", files[0].Name)
	assert.False(t, files[0].Enabled)
	assert.Error(t, files[0].Err)

	assert.Equal(t, "sshd.toml", files[1].Name)
	assert.True(t, files[1].Enabled)
	require.NoError(t, files[1].Err)
	require.Len(t, files[1].Scans, 2)
	assert.Equal(t, "ssh", files[1].Scans[0].Name)
	assert.Equal(t, "ssh brute force", files[1].Scans[0].Desc)
	assert.True(t, files[1].Scans[0].Enabled)
	assert.False(t, files[1].Scans[1].Enabled)

	assert.Equal(t, "web.toml", files[2].Name)
	assert.False(t, files[2].Enabled)
}

func TestListMissingDir(t *testing.T) {
	files, err := List(filepath.Join(t.TempDir(), "nope"))
	require.NoError(t, err)
	assert.Empty(t, files)
}

func TestSetEnabled(t *testing.T) {
	_, dir := setup(t)
	files, err := List(dir)
	require.NoError(t, err)
	ssh := files[1]

	require.NoError(t, ssh.SetEnabled(false))
	assert.False(t, ssh.Enabled)
	assert.Equal(t, filepath.Join(dir, "sshd.toml.disabled"), ssh.Path)
	assert.NoFileExists(t, filepath.Join(dir, "sshd.toml"))
	assert.FileExists(t, ssh.Path)

	require.NoError(t, ssh.SetEnabled(true))
	assert.True(t, ssh.Enabled)
	assert.Equal(t, filepath.Join(dir, "sshd.toml"), ssh.Path)
	assert.FileExists(t, ssh.Path)

	// no-op when already in that state
	require.NoError(t, ssh.SetEnabled(true))
	assert.FileExists(t, ssh.Path)
}

func TestSetEnabledWontOverwrite(t *testing.T) {
	_, dir := setup(t)
	write(t, filepath.Join(dir, "web.toml"), "# someone else's file\n")

	files, err := List(dir)
	require.NoError(t, err)
	var web *File
	for _, f := range files {
		if f.Path == filepath.Join(dir, "web.toml.disabled") {
			web = f
		}
	}
	require.NotNil(t, web)

	assert.Error(t, web.SetEnabled(true))
	assert.False(t, web.Enabled)
	assert.FileExists(t, filepath.Join(dir, "web.toml.disabled"))
	data, _ := os.ReadFile(filepath.Join(dir, "web.toml"))
	assert.Equal(t, "# someone else's file\n", string(data))
}

func TestCheck(t *testing.T) {
	cfgFile, dir := setup(t)

	cfg, err := Check(cfgFile, dir)
	require.NoError(t, err)
	require.Len(t, cfg.Compiled, 1)
	assert.Equal(t, "ssh", cfg.Compiled[0].Name)

	// enabling the file with the bad action breaks the config
	files, err := List(dir)
	require.NoError(t, err)
	require.NoError(t, files[2].SetEnabled(true))
	_, err = Check(cfgFile, dir)
	assert.ErrorContains(t, err, `unknown action "nope"`)
}

func TestDir(t *testing.T) {
	cfgFile, _ := setup(t)
	assert.Equal(t, "/flag", Dir("/flag", cfgFile))
	assert.Equal(t, "/etc/scanban.d", Dir("", cfgFile))

	write(t, cfgFile, mainCfg+"\n[daemon]\ninclude = \"/custom\"\n")
	assert.Equal(t, "/custom", Dir("", cfgFile))
}
