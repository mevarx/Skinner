package tui

import (
	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"

	"github.com/mevarx/Skinner/internal/config"
)

// Keep the picker and command completion on the same three-preset catalog.
type themeItem struct {
	name        string
	label       string
	description string
}

func (t themeItem) Title() string       { return t.label }
func (t themeItem) Description() string { return t.description }
func (t themeItem) FilterValue() string { return t.name }

func themeListItems() []list.Item {
	catalog := ThemeCatalog()
	items := make([]list.Item, 0, len(catalog))
	for _, theme := range catalog {
		description := "Graphite / signal red"
		switch theme.Name {
		case PhosphorThemeName:
			description = "Black / phosphor green"
		case AmberThemeName:
			description = "Black / warm amber"
		}
		items = append(items, themeItem{name: theme.Name, label: theme.Label, description: description})
	}
	return items
}

// newThemePickerList builds the theme list with the shared picker mechanics.
// It is also used at NewModel time so resize never touches a zero-value list.
func newThemePickerList(items []list.Item, width, height int) list.Model {
	w, h := paletteSize(width, height)
	l := list.New(items, pickerDelegate(), w, h)
	l.Title = ""
	l.SetShowStatusBar(false)
	l.SetFilteringEnabled(true)
	l.DisableQuitKeybindings()
	l.Styles.Title = pickerTitleStyle
	l.Styles.NoItems = pickerNoItemsStyle
	return l
}

func (m *Model) openThemePicker() {
	m.clearCompletion()
	m.themeBaseName = activeTheme.Name
	m.themeItems = themeListItems()
	m.themePicker = newThemePickerList(m.themeItems, m.width, m.height)
	for i, item := range m.themeItems {
		if ti, ok := item.(themeItem); ok && ti.name == activeTheme.Name {
			m.themePicker.Select(i)
			break
		}
	}
	m.overlays.push(overlayTheme)
}

func (m *Model) resizeThemePicker() {
	w, h := paletteSize(m.width, m.height)
	m.themePicker.SetWidth(w)
	m.themePicker.SetHeight(h)
}

func (m *Model) closeThemePicker() {
	m.overlays.pop(overlayTheme)
}

func (m Model) updateThemePicker(msg tea.KeyPressMsg) (Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		// Revert to the theme that was active when the picker opened.
		_ = m.ApplyTheme(m.themeBaseName)
		m.closeThemePicker()
		return m, nil
	case "enter":
		var cmd tea.Cmd
		if sel, ok := m.themePicker.SelectedItem().(themeItem); ok {
			if err := m.ApplyTheme(sel.name); err != nil {
				m.addMessage(ChatMessage{Role: RoleError, Label: "Skinner", Content: "Theme failed: " + err.Error()})
				cmd = m.showToast(toastError, "Theme failed: "+err.Error())
			} else if err := m.persistActiveTheme(sel.name); err != nil {
				m.addMessage(ChatMessage{Role: RoleError, Label: "Skinner", Content: "Theme not saved: " + err.Error()})
				cmd = m.showToast(toastError, "Theme not saved: "+err.Error())
			} else {
				cmd = m.showToast(toastSuccess, "Theme saved: "+sel.name)
			}
		}
		m.closeThemePicker()
		return m, cmd
	case "up":
		m.themePicker.CursorUp()
		m.previewThemeSelection()
		return m, nil
	case "down":
		m.themePicker.CursorDown()
		m.previewThemeSelection()
		return m, nil
	}
	var cmd tea.Cmd
	m.themePicker, cmd = filterListUpdate(m.themePicker, m.themeItems, msg)
	m.previewThemeSelection()
	return m, cmd
}

func (m *Model) previewThemeSelection() {
	if sel, ok := m.themePicker.SelectedItem().(themeItem); ok {
		_ = m.ApplyTheme(sel.name)
	}
}

// persistActiveTheme writes the choice to config so it survives restarts.
func (m *Model) persistActiveTheme(name string) error {
	return persistActiveThemeAt(m.configPath, name)
}

func persistActiveThemeAt(configPath, name string) error {
	var (
		cfg config.Config
		err error
	)
	if configPath != "" {
		cfg, err = config.LoadFromPath(configPath)
	} else {
		cfg, err = config.Load()
	}
	if err != nil {
		return err
	}
	cfg.TUI.ActiveTheme = name
	if configPath != "" {
		return config.SaveToPath(cfg, configPath)
	}
	return config.Save(cfg)
}

func (m *Model) renderThemePicker() string {
	width := max(34, min(70, m.width-2))
	body := m.themePicker.View() + "\n" + dialogHelp(
		[2]string{"↑↓", "preview"}, [2]string{"enter", "save"}, [2]string{"esc", "revert"},
	)
	return dialogFrame("Terminal palettes", dialogNormal, body, width)
}
