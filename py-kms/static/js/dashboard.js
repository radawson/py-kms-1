"use strict";

(function() {
    window.chartInstances = [];
    var pollInterval = null;
    
    function getStatsFromDOM() {
        var container = document.getElementById("stats-container");
        if (!container) {
            return { total: 0, active: 0, windows: 0, office: 0 };
        }
        return {
            total: parseInt(container.dataset.total, 10) || 0,
            active: parseInt(container.dataset.active, 10) || 0,
            windows: parseInt(container.dataset.windows, 10) || 0,
            office: parseInt(container.dataset.office, 10) || 0
        };
    }
    
    function getCsrfToken() {
        var panel = document.getElementById("notifications-panel");
        return panel ? panel.dataset.csrf : "";
    }
    
    function initCharts() {
        var data = getStatsFromDOM();
        var colors = window.getChartColors();
        
        var distCtx = document.getElementById("distributionChart");
        if (distCtx) {
            var distChart = new Chart(distCtx, {
                type: "doughnut",
                data: {
                    labels: ["Windows", "Office"],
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
                            position: "bottom",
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
        
        var statusCtx = document.getElementById("statusChart");
        if (statusCtx) {
            var statusChart = new Chart(statusCtx, {
                type: "bar",
                data: {
                    labels: ["Activated", "Not Activated"],
                    datasets: [{
                        label: "Clients",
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
    
    function resolveNotification(id, row) {
        var csrf = getCsrfToken();
        
        window.apiFetch("/api/notifications/resolve/" + id, {
            method: "POST",
            headers: {
                "X-CSRF-Token": csrf
            }
        })
        .then(function() {
            if (row) {
                row.style.opacity = "0";
                row.style.transition = "opacity 0.3s";
                setTimeout(function() { 
                    row.remove(); 
                    checkEmptyNotifications();
                }, 300);
            }
        })
        .catch(function(err) {
            console.error("Failed to resolve:", err);
        });
    }
    
    function checkEmptyNotifications() {
        var tbody = document.getElementById("notifications-body");
        if (!tbody) return;
        
        var rows = tbody.querySelectorAll("tr[data-id]");
        if (rows.length === 0) {
            var existingEmpty = document.getElementById("no-notifications-row");
            if (!existingEmpty) {
                var emptyRow = document.createElement("tr");
                emptyRow.id = "no-notifications-row";
                emptyRow.innerHTML = '<td colspan="4" class="text-center py-4 text-muted">No unknown activation attempts.</td>';
                tbody.appendChild(emptyRow);
            }
        }
    }
    
    function initResolveButtons() {
        document.querySelectorAll(".resolve-btn").forEach(function(btn) {
            btn.addEventListener("click", function() {
                var id = this.dataset.id;
                var row = document.querySelector('tr[data-id="' + id + '"]');
                resolveNotification(id, row);
            });
        });
    }
    
    function fetchNotifications() {
        window.apiFetch("/api/notifications")
            .then(function(data) {
                updateNotificationsTable(data.notifications || []);
            })
            .catch(function(err) {
                console.error("Failed to fetch notifications:", err);
            });
    }
    
    function updateNotificationsTable(notifications) {
        var tbody = document.getElementById("notifications-body");
        if (!tbody) return;
        
        var existingIds = new Set();
        tbody.querySelectorAll("tr[data-id]").forEach(function(row) {
            existingIds.add(row.dataset.id);
        });
        
        var newIds = new Set(notifications.map(function(n) { return String(n.id); }));
        
        tbody.querySelectorAll("tr[data-id]").forEach(function(row) {
            if (!newIds.has(row.dataset.id)) {
                row.remove();
            }
        });
        
        notifications.forEach(function(notification) {
            var id = String(notification.id);
            if (!existingIds.has(id)) {
                var emptyRow = document.getElementById("no-notifications-row");
                if (emptyRow) {
                    emptyRow.remove();
                }
                
                var row = document.createElement("tr");
                row.dataset.id = id;
                row.innerHTML = 
                    '<td>' + escapeHtml(notification.timestamp) + '</td>' +
                    '<td>' + escapeHtml(notification.client_ip) + '</td>' +
                    '<td class="font-mono text-xs">' + escapeHtml(truncateGuid(notification.sku_id, 16)) + '</td>' +
                    '<td>' +
                        '<button class="btn btn-sm btn-secondary resolve-btn" data-id="' + id + '">' +
                            '<i class="fas fa-check mr-1" aria-hidden="true"></i> Resolve' +
                        '</button>' +
                    '</td>';
                
                var btn = row.querySelector(".resolve-btn");
                btn.addEventListener("click", function() {
                    resolveNotification(id, row);
                });
                
                tbody.appendChild(row);
            }
        });
        
        checkEmptyNotifications();
    }
    
    function escapeHtml(str) {
        if (!str) return "";
        var div = document.createElement("div");
        div.textContent = str;
        return div.innerHTML;
    }
    
    function truncateGuid(guid, len) {
        if (!guid) return "";
        if (guid.length <= len) return guid;
        return guid.substring(0, len) + "...";
    }
    
    function startPolling() {
        if (pollInterval) {
            clearInterval(pollInterval);
        }
        pollInterval = setInterval(fetchNotifications, 30000);
    }
    
    function stopPolling() {
        if (pollInterval) {
            clearInterval(pollInterval);
            pollInterval = null;
        }
    }
    
    document.addEventListener("DOMContentLoaded", function() {
        initCharts();
        initResolveButtons();
        startPolling();
    });
    
    document.addEventListener("visibilitychange", function() {
        if (document.hidden) {
            stopPolling();
        } else {
            fetchNotifications();
            startPolling();
        }
    });
})();
