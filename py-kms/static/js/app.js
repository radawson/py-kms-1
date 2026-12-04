// Main application JavaScript
(function() {
  'use strict';

  // Mobile sidebar navigation
  function initSidebar() {
    var sidebar = document.getElementById('sidebar');
    var overlay = document.getElementById('sidebar-overlay');
    var openBtn = document.getElementById('open-sidebar');
    var closeBtn = document.getElementById('close-sidebar');

    function openSidebar() {
      sidebar.classList.remove('-translate-x-full');
      overlay.classList.remove('hidden');
      document.body.style.overflow = 'hidden';
    }

    function closeSidebar() {
      sidebar.classList.add('-translate-x-full');
      overlay.classList.add('hidden');
      document.body.style.overflow = '';
    }

    if (openBtn) {
      openBtn.addEventListener('click', openSidebar);
    }
    if (closeBtn) {
      closeBtn.addEventListener('click', closeSidebar);
    }
    if (overlay) {
      overlay.addEventListener('click', closeSidebar);
    }

    // Close on escape key
    document.addEventListener('keydown', function(e) {
      if (e.key === 'Escape' && !sidebar.classList.contains('-translate-x-full')) {
        closeSidebar();
      }
    });
  }

  // Theme toggle
  function initThemeToggle() {
    var toggle = document.getElementById('theme-toggle');
    if (toggle && window.ThemeManager) {
      toggle.addEventListener('click', function() {
        window.ThemeManager.toggle();
      });
    }
  }

  // CSRF token helper
  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) return meta.getAttribute('content');
    var input = document.querySelector('input[name="_csrf_token"]');
    if (input) return input.value;
    return '';
  }

  // API fetch helper with CSRF
  window.apiFetch = function(url, options) {
    options = options || {};
    options.headers = options.headers || {};
    
    if (['POST', 'PUT', 'DELETE', 'PATCH'].indexOf(options.method) !== -1) {
      options.headers['X-CSRF-Token'] = getCsrfToken();
    }
    
    return fetch(url, options).then(function(response) {
      if (!response.ok) {
        throw new Error('Request failed: ' + response.status);
      }
      return response.json();
    });
  };

  // Chart.js theme colors
  window.getChartColors = function() {
    var isDark = document.documentElement.classList.contains('dark');
    return {
      primary: isDark ? '#3b82f6' : '#2563eb',
      success: isDark ? '#10b981' : '#059669',
      warning: isDark ? '#f59e0b' : '#d97706',
      danger: isDark ? '#ef4444' : '#dc2626',
      cyan: isDark ? '#06b6d4' : '#0891b2',
      text: isDark ? '#e5e7eb' : '#374151',
      textMuted: isDark ? '#9ca3af' : '#6b7280',
      grid: isDark ? '#374151' : '#e5e7eb',
      background: isDark ? '#1f2937' : '#ffffff',
    };
  };

  // Update charts when theme changes
  window.updateChartsTheme = function() {
    if (window.chartInstances) {
      var colors = getChartColors();
      window.chartInstances.forEach(function(chart) {
        if (chart.options.scales) {
          if (chart.options.scales.x) {
            chart.options.scales.x.ticks.color = colors.text;
            chart.options.scales.x.grid.color = colors.grid;
          }
          if (chart.options.scales.y) {
            chart.options.scales.y.ticks.color = colors.text;
            chart.options.scales.y.grid.color = colors.grid;
          }
        }
        if (chart.options.plugins && chart.options.plugins.legend) {
          chart.options.plugins.legend.labels.color = colors.text;
        }
        chart.update();
      });
    }
  };

  // Watch for theme changes
  var observer = new MutationObserver(function(mutations) {
    mutations.forEach(function(mutation) {
      if (mutation.attributeName === 'class') {
        window.updateChartsTheme();
      }
    });
  });
  observer.observe(document.documentElement, { attributes: true });

  // Initialize on DOM ready
  document.addEventListener('DOMContentLoaded', function() {
    initSidebar();
    initThemeToggle();
  });
})();
