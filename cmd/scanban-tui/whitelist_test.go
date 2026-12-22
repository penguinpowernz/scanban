package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/penguinpowernz/scanban/pkg/dropin"
)

func TestWhitelistRowsSorted(t *testing.T) {
	es := []dropin.WhitelistEntry{{Entry: "2.2.2.2", Source: "whitelist.toml", Enabled: true}, {Entry: "1.1.1.1", Source: "main config", Enabled: true}, {Entry: "3.3.3.3", Source: "off.toml"}}
	assert.Equal(t, "main config", sortedWhitelist(es)[0].Source)
	assert.Len(t, wlRows(es), 3)
	assert.Equal(t, "1.1.1.1", wlRows(es)[0][0])
}

func TestWhitelistFlow(t *testing.T) {
	m, dir := testModel(t)
	m.width, m.height = 100, 30

	press(m, "5", "w", "not an ip", "enter")
	require.NotNil(t, m.wlForm)
	assert.Error(t, m.wlForm.err)
	press(m, "esc")
	assert.Nil(t, m.wlForm)

	press(m, "w", "10.0.0.0/8", "enter")
	assert.Nil(t, m.wlForm)
	assert.True(t, m.dirty)
	require.Len(t, m.wl, 1)
	assert.Equal(t, "10.0.0.0/8", m.wl[0].Entry)
	assert.NoError(t, m.checkErr)
	_, err := os.Stat(filepath.Join(dir, dropin.WhitelistFile))
	assert.NoError(t, err)
	assert.Contains(t, m.View(), "10.0.0.0/8")

	press(m, "x")
	assert.Empty(t, m.wl)
}

func TestWhitelistFromBans(t *testing.T) {
	m, _ := testModel(t)
	m.bans = []banRow{{IP: "6.6.6.6", Expires: time.Now().Add(time.Hour)}}
	press(m, "3", "w")
	require.NotNil(t, m.wlForm)
	assert.Equal(t, "6.6.6.6", m.wlForm.in.String())
	press(m, "enter")
	require.Len(t, m.wl, 1)
	assert.Equal(t, "6.6.6.6", m.wl[0].Entry)
}
