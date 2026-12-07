"use strict";

(function() {
    var modal = document.getElementById("details-modal");
    var overlay = document.getElementById("modal-overlay");
    var closeBtn = document.getElementById("close-modal");
    var modalContent = modal ? modal.querySelector("[role='document']") : null;
    var previouslyFocused = null;
    
    function getFocusableElements() {
        if (!modal) return [];
        return modal.querySelectorAll(
            'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
        );
    }
    
    function trapFocus(e) {
        if (modal.classList.contains("hidden")) return;
        
        var focusable = getFocusableElements();
        if (focusable.length === 0) return;
        
        var firstEl = focusable[0];
        var lastEl = focusable[focusable.length - 1];
        
        if (e.shiftKey && document.activeElement === firstEl) {
            e.preventDefault();
            lastEl.focus();
        } else if (!e.shiftKey && document.activeElement === lastEl) {
            e.preventDefault();
            firstEl.focus();
        }
    }
    
    var STATUS_VARIANTS = ["badge-success", "badge-warning", "badge-error", "badge-info"];

    function syncModalStatus(row) {
        if (!modal || !row) return;
        var srcBadge = row.querySelector(".status-badge");
        var modalBadge = modal.querySelector(".status-badge");
        var modalDetail = document.getElementById("modal-status-detail");
        if (!srcBadge || !modalBadge) return;
        // Bubbles may have been moved to document.body while open.
        var srcBubble = document.getElementById(srcBadge.getAttribute("aria-describedby"));
        var modalBubble = document.getElementById(modalBadge.getAttribute("aria-describedby"));
        var srcText = srcBubble ? srcBubble.querySelector(".status-tip-text") : null;
        var modalText = modalBubble ? modalBubble.querySelector(".status-tip-text") : null;

        modalBadge.textContent = srcBadge.textContent.trim();
        if (modalText && srcText) modalText.textContent = srcText.textContent.trim();
        if (modalDetail && srcBubble) {
            modalDetail.textContent = srcBubble.textContent.replace(/\s+/g, " ").trim();
        }
        STATUS_VARIANTS.forEach(function(name) {
            modalBadge.classList.remove(name);
        });
        STATUS_VARIANTS.forEach(function(name) {
            if (srcBadge.classList.contains(name)) modalBadge.classList.add(name);
        });
    }

    function openModal(data) {
        if (!modal) return;
        
        previouslyFocused = document.activeElement;
        
        document.getElementById("modal-machine-id").textContent = data.machineId || "N/A";
        document.getElementById("modal-sku-id").textContent = data.skuId || "N/A";
        document.getElementById("modal-epid").textContent = data.epid || "N/A";
        syncModalStatus(data.row);
        
        modal.classList.remove("hidden");
        document.body.style.overflow = "hidden";
        
        var focusable = getFocusableElements();
        if (focusable.length > 0) {
            focusable[0].focus();
        }
    }
    
    function closeModal() {
        if (!modal) return;
        
        modal.classList.add("hidden");
        document.body.style.overflow = "";
        
        if (previouslyFocused && previouslyFocused.focus) {
            previouslyFocused.focus();
        }
        previouslyFocused = null;
    }
    
    document.addEventListener("DOMContentLoaded", function() {
        document.querySelectorAll(".details-btn").forEach(function(btn) {
            btn.addEventListener("click", function() {
                openModal({
                    machineId: this.dataset.machineId,
                    skuId: this.dataset.skuId,
                    epid: this.dataset.epid,
                    row: this.closest("tr")
                });
            });
        });
        
        if (closeBtn) {
            closeBtn.addEventListener("click", closeModal);
        }
        
        if (overlay) {
            overlay.addEventListener("click", closeModal);
        }
        
        document.addEventListener("keydown", function(e) {
            if (!modal || modal.classList.contains("hidden")) return;
            
            if (e.key === "Escape") {
                if (e.defaultPrevented) return;
                closeModal();
            } else if (e.key === "Tab") {
                trapFocus(e);
            }
        });
    });
})();
