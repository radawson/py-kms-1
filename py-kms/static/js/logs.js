// Logs page functionality
(function() {
  'use strict';
  
  var logContent = document.getElementById('log-content');
  var logContainer = document.getElementById('log-container');
  var refreshBtn = document.getElementById('refresh-btn');
  var autoRefresh = document.getElementById('auto-refresh');
  var logLevel = document.getElementById('log-level');
  var refreshInterval = null;
  
  function escapeHtml(text) {
    var div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }
  
  function fetchLogs() {
    window.apiFetch('/api/logs')
      .then(function(data) {
        if (data.error) {
          logContent.innerHTML = '<p class="text-amber-400">' + escapeHtml(data.error) + '</p>';
          return;
        }
        
        var logs = data.logs || [];
        var selectedLevel = logLevel.value;
        
        if (selectedLevel !== 'all') {
          logs = logs.filter(function(log) {
            return log.level === selectedLevel;
          });
        }
        
        if (logs.length === 0) {
          logContent.innerHTML = '<p class="text-gray-500">No logs to display.</p>';
          return;
        }
        
        var html = logs.map(function(log) {
          return '<div class="log-line ' + log.level + '">' + escapeHtml(log.text) + '</div>';
        }).join('');
        
        logContent.innerHTML = html;
        
        // Auto-scroll to bottom
        logContainer.scrollTop = logContainer.scrollHeight;
      })
      .catch(function(err) {
        logContent.innerHTML = '<p class="text-red-400">Failed to load logs.</p>';
        console.error('Error loading logs:', err);
      });
  }
  
  document.addEventListener('DOMContentLoaded', function() {
    // Initial load
    fetchLogs();
    
    // Manual refresh
    refreshBtn.addEventListener('click', fetchLogs);
    
    // Auto-refresh toggle
    autoRefresh.addEventListener('change', function() {
      if (this.checked) {
        refreshInterval = setInterval(fetchLogs, 5000);
      } else {
        clearInterval(refreshInterval);
        refreshInterval = null;
      }
    });
    
    // Level filter
    logLevel.addEventListener('change', fetchLogs);
  });
})();
