package config

import (
	"path/filepath"
	"testing"
)

func TestSkinnerPrivateStatePaths(t *testing.T) {
	configHome, dataHome := t.TempDir(), t.TempDir()
	t.Setenv("APPDATA", configHome)
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("LOCALAPPDATA", dataHome)
	t.Setenv("XDG_DATA_HOME", dataHome)

	if got, want := ConfigFilePath(), filepath.Join(configHome, "skinner", "config.toml"); got != want {
		t.Errorf("ConfigFilePath() = %q, want %q", got, want)
	}
	if got, want := LogFilePath(), filepath.Join(dataHome, "skinner", "logs", "skinner.log"); got != want {
		t.Errorf("LogFilePath() = %q, want %q", got, want)
	}
	if got, want := SessionDir(), filepath.Join(dataHome, "skinner", "sessions"); got != want {
		t.Errorf("SessionDir() = %q, want %q", got, want)
	}
}
