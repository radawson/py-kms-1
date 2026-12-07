// Theme management - loaded in <head> to prevent flash
// Supports: 'light', 'dark', 'system'
(function() {
  var STORAGE_KEY = 'pykms-theme';
  
  function getStoredTheme() {
    try {
      return localStorage.getItem(STORAGE_KEY);
    } catch (e) {
      return null;
    }
  }
  
  function getSystemTheme() {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  
  function applyTheme(theme) {
    var isDark = theme === 'dark' || (theme === 'system' && getSystemTheme() === 'dark');
    document.documentElement.classList.toggle('dark', isDark);
  }
  
  // Apply theme immediately (before DOM loads)
  var stored = getStoredTheme();
  var theme = stored || 'system';
  applyTheme(theme);
  
  // Listen for system theme changes when in system mode
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function() {
    var current = getStoredTheme() || 'system';
    if (current === 'system') {
      applyTheme('system');
    }
  });
  
  // Expose API for toggle
  window.ThemeManager = {
    get: function() {
      return getStoredTheme() || 'system';
    },
    set: function(theme) {
      try {
        if (theme === 'system') {
          localStorage.removeItem(STORAGE_KEY);
        } else {
          localStorage.setItem(STORAGE_KEY, theme);
        }
      } catch (e) {}
      applyTheme(theme);
      this.updateUI();
    },
    toggle: function() {
      var themes = ['light', 'dark', 'system'];
      var current = this.get();
      var next = themes[(themes.indexOf(current) + 1) % themes.length];
      this.set(next);
    },
    updateUI: function() {
      var theme = this.get();
      var icons = document.querySelectorAll('[data-theme-icon]');
      icons.forEach(function(el) {
        el.style.display = el.dataset.themeIcon === theme ? 'block' : 'none';
      });
      var labels = document.querySelectorAll('[data-theme-label]');
      labels.forEach(function(el) {
        el.textContent = theme.charAt(0).toUpperCase() + theme.slice(1);
      });
    }
  };

  // The script runs from <head>, before the toggle markup exists.
  function syncThemeControl() {
    window.ThemeManager.updateUI();
  }
  function bindLoginThemeToggle() {
    var toggle = document.getElementById('theme-toggle-login');
    if (toggle && window.ThemeManager) {
      toggle.addEventListener('click', function() {
        window.ThemeManager.toggle();
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() {
      syncThemeControl();
      bindLoginThemeToggle();
    });
  } else {
    syncThemeControl();
    bindLoginThemeToggle();
  }
})();
