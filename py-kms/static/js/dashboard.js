// Dashboard charts and interactions
(function() {
  'use strict';
  
  window.chartInstances = [];
  
  function initCharts() {
    var data = window.dashboardData || { windows: 0, office: 0, active: 0, total: 0 };
    var colors = window.getChartColors();
    
    // Distribution Chart (Pie)
    var distCtx = document.getElementById('distributionChart');
    if (distCtx) {
      var distChart = new Chart(distCtx, {
        type: 'doughnut',
        data: {
          labels: ['Windows', 'Office'],
          datasets: [{
            data: [data.windows, data.office],
            backgroundColor: [colors.cyan, colors.warning],
            borderWidth: 0
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: 'bottom',
              labels: {
                color: colors.text,
                padding: 20,
                usePointStyle: true
              }
            }
          }
        }
      });
      window.chartInstances.push(distChart);
    }
    
    // Status Chart (Bar)
    var statusCtx = document.getElementById('statusChart');
    if (statusCtx) {
      var statusChart = new Chart(statusCtx, {
        type: 'bar',
        data: {
          labels: ['Activated', 'Not Activated'],
          datasets: [{
            label: 'Clients',
            data: [data.active, data.total - data.active],
            backgroundColor: [colors.success, colors.danger],
            borderWidth: 0,
            borderRadius: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              display: false
            }
          },
          scales: {
            x: {
              ticks: { color: colors.text },
              grid: { display: false }
            },
            y: {
              beginAtZero: true,
              ticks: { color: colors.text },
              grid: { color: colors.grid }
            }
          }
        }
      });
      window.chartInstances.push(statusChart);
    }
  }
  
  function initResolveButtons() {
    document.querySelectorAll('.resolve-btn').forEach(function(btn) {
      btn.addEventListener('click', function() {
        var id = this.dataset.id;
        var row = document.querySelector('tr[data-id="' + id + '"]');
        
        window.apiFetch('/api/notifications/resolve/' + id, { method: 'POST' })
          .then(function() {
            if (row) {
              row.style.opacity = '0';
              setTimeout(function() { row.remove(); }, 300);
            }
          })
          .catch(function(err) {
            console.error('Failed to resolve:', err);
          });
      });
    });
  }
  
  document.addEventListener('DOMContentLoaded', function() {
    initCharts();
    initResolveButtons();
  });
})();
