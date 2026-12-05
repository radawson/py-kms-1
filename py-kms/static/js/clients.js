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
    
    function openModal(data) {
        if (!modal) return;
        
        previouslyFocused = document.activeElement;
        
        document.getElementById("modal-machine-id").textContent = data.machineId || "N/A";
        document.getElementById("modal-sku-id").textContent = data.skuId || "N/A";
        document.getElementById("modal-epid").textContent = data.epid || "N/A";
        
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
                    epid: this.dataset.epid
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
                closeModal();
            } else if (e.key === "Tab") {
                trapFocus(e);
            }
        });
    });
})();
